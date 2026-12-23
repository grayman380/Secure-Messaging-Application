'''
Outline:
Serialises and validates every structured message sent over the network,
replacing pickle. pickle.loads can execute arbitrary code chosen by whoever
produced the bytes; json.loads can only ever produce dicts, lists, strings,
numbers, booleans and None.

Parsing JSON safely is only half of it. Every message is also checked against
a schema: the command must be known, every field must be present (unless
optional), no unexpected fields are allowed, and each value must have the
right type, length and range. Elliptic curve points are checked to lie on the
curve, which protects against invalid-curve attacks on the Diffie-Hellman
exchanges. Anything that fails raises ProtocolError.

Wire formats:
  - Control messages: UTF-8 JSON objects with a 'cmd' field. bytes values are
    base64 strings and point coordinates are lowercase hex strings (so clients
    in other languages never have to parse integers larger than 2**53).
  - Envelope: the outer (uid, payload) pair is a small binary layout: one
    byte giving the uid's length, the uid in ASCII, then the raw payload. Payloads can be up to
    100 MB of ciphertext, so base64-ing them inside JSON would waste a third
    more space for no benefit.
'''

# Python Imports
import json
import re
from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from dataclasses import dataclass
from functools import cache

# Local Imports
from crypto import kem
from crypto.ec.elliptic_curves import EllipticCurve, Point
from crypto.server_words import load_words, word_set


class ProtocolError(ValueError):
    '''Raised when a message is malformed, doesn't match its schema, or can't be encoded.'''


@dataclass(frozen=True)
class Field:
    '''Describes one field of a message.

    kind is one of:
        'str'               a string of at most max_len characters
        'uid'               a user's unique ID: three list words joined by hyphens
        'curve'             the name of a supported curve
        'bytes'             raw bytes (base64 on the wire), length or max_len enforced
        'signature'         an ECDSA signature: exactly ec.signature_size bytes
        'compressed_point'  an encoded point: ec.cpwps bytes, decompressing to a point on the curve
        'point'             an (x, y) tuple of ints lying on the curve
        'point_list'        a list of at most max_len points
        'curve_bytes_map'   {curve name: compressed point on that curve} for every supported curve
        'kem_public'        a HybridKem encapsulation key for the curve's level (see crypto/kem.py)
        'kem_ciphertext'    a HybridKem ciphertext for the curve's level
    '''
    kind: str
    required: bool = True
    length: int | None = None   # exact length (bytes)
    max_len: int | None = None  # maximum length (str, bytes) or item count (point_list)
    secret: bool = False        # never shown by Protocol.describe(), e.g. in the server's log


class Protocol:
    '''Encodes and decodes the application's network messages.

    Control messages:
        data: bytes = Protocol.encode('QueryUID', uid=peer_uid)
        msg: dict = Protocol.decode(data, ec)   # {'cmd': 'QueryUID', 'uid': '...'}

    Envelope (who a message is for, or who it is from):
        data: bytes = Protocol.pack_envelope(recipient_uid, payload)
        uid, payload = Protocol.unpack_envelope(data)
    '''

    # A user's unique ID is UID_WORD_COUNT random words from the word list (crypto/wordlist.txt), joined
    # by hyphens, e.g. 'maple-orbit-tunnel': 2048 ** 3, about 8.6 billion, so they can't be found by
    # trying them all. The server's uid is a single word that isn't on the list, so no user can have it
    UID_WORD_COUNT: int = 3
    UID_SEPARATOR: str = '-'
    SERVER_UID: str = 'server'
    MAX_UID_LENGTH: int = 64  # longest uid an envelope may carry; real ones are at most 26 characters
    SUPPORTED_CURVES: tuple[str, ...] = ('P-224', 'P-256', 'P-384', 'P-521')
    DEFAULT_CURVE: str = 'P-521'  # the strongest: a server uses it unless started with another

    MAX_MESSAGE_SIZE: int = 128 * 1024  # control messages are small; refuse anything bigger before parsing

    _HEX_COORDINATE = re.compile(r'[0-9a-f]{1,140}')  # 521-bit coordinates are at most 131 hex digits

    SCHEMAS: dict[str, dict[str, Field]] = {  # noqa: RUF012
        # Server -> client: the first message on every connection, before encryption is set up. The
        # server chooses the curve, so everyone on a server uses the same one and can talk to each other.
        # It isn't signed, but it doesn't need to be: the curve name is part of the signed ServerHello,
        # and the server refuses a handshake on any other curve, so changing it only stops the connection
        'ServerCurve': {
            'curve_name': Field('curve'),
        },
        # Client -> server: start of the ECDHE_ECDSA handshake, on the curve from ServerCurve
        'InitDiffieHellman': {
            'curve_name': Field('curve'),
            'client_ephemeral_public': Field('point'),
        },
        # Server -> client: reply to InitDiffieHellman. signature is over server_hello_signed_data(), not
        # just document, so it can't be reused in another handshake or with a different ephemeral key.
        # server_keys has the server's public identity key for every curve: the one for the client's
        # curve checks the signature, and all of them together give the server's words
        'ServerHello': {
            'server_keys': Field('curve_bytes_map'),
            'public_EKs': Field('point'),
            'document': Field('bytes', length=32),
            'signature': Field('signature'),
        },
        'RegisterUID': {},
        'RegisterPassword': {
            'salt': Field('bytes', length=16),
            'hashed_password': Field('bytes', length=64, secret=True),  # pbkdf2_hmac('sha3_512', ...)
            'public_IKs': Field('curve_bytes_map'),
        },
        'LoginUID': {
            'uid': Field('uid'),
        },
        'LoginPassword': {
            'password': Field('str', max_len=1024, secret=True),
        },
        'QueryUID': {
            'uid': Field('uid'),
        },
        # Starting a chat. Bob is always online when Alice starts one, so instead of leaving keys with the
        # server, he makes one-time prekeys for each chat when asked:
        #   Alice -> server   EstablishConnection   Alice wants to chat with peer_uid (Bob)
        #   server -> Bob     PrekeyRequest         peer_uid (Alice) wants to chat
        #   Bob -> server     SharePrekeys          one-time prekeys made just for peer_uid (Alice)
        #   server -> Alice   PrekeyBundle          those prekeys, with Bob's identity key added
        #   Alice -> Bob      X3DHInit              relayed by the server
        'EstablishConnection': {
            'peer_uid': Field('uid'),
        },
        'PrekeyRequest': {
            'peer_uid': Field('uid'),
        },
        # signature is IK_B's over prekey_signed_data(), so the keys only fit the chat they were made for
        'SharePrekeys': {
            'peer_uid': Field('uid'),
            'OPK': Field('compressed_point'),
            'PQPK': Field('kem_public'),
            'signature': Field('signature'),
        },
        # peer_uid is Bob, so Alice can tell which request it answers
        'PrekeyBundle': {
            'peer_uid': Field('uid'),
            'IPK': Field('compressed_point'),
            'OPK': Field('compressed_point'),
            'PQPK': Field('kem_public'),
            'signature': Field('signature'),
        },
        'X3DHInit': {
            'IPKa': Field('point'),
            'EPKa': Field('point'),
            'ciphertext': Field('bytes', max_len=4096),  # the first message, encrypted with the double ratchet
            'prekey_id': Field('bytes', length=kem.KEY_ID_BYTES),  # kem.key_id(PQPK): which of Bob's prekeys
            'KEM_ciphertext': Field('kem_ciphertext'),
        },
    }

    #####################################################################################
    # CONTROL MESSAGES
    @classmethod
    def encode(cls, cmd: str, **fields) -> bytes:
        '''Serialises a control message to JSON bytes.
        Raises ProtocolError if the command is unknown, a field is missing or
        unexpected, or a value has the wrong type.'''
        schema: dict[str, Field] = cls._get_schema(cmd)
        cls._check_field_names(schema, fields)

        message: dict = {'cmd': cmd}
        for name, value in fields.items():
            message[name] = cls._encode_value(schema[name], name, value)

        return json.dumps(message, separators=(',', ':')).encode()

    @classmethod
    def decode(cls, data: bytes, ec: EllipticCurve | None = None,
               expected: str | set[str] | None = None) -> dict:
        '''Parses and validates a control message.

        ec is the curve to validate points and signatures against. It may be omitted for
        messages that carry their own curve name (InitDiffieHellman) or that contain no
        curve-dependent fields.

        expected optionally restricts which command(s) are acceptable here, e.g. a client
        waiting for the handshake reply should pass expected='ServerHello'.

        Returns a dict with 'cmd' and every field converted back to its Python type:
        bytes for bytes fields, (x, y) int tuples for points, lists of tuples for point lists.
        Raises ProtocolError for anything malformed.'''
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError('Message must be bytes')
        if len(data) > cls.MAX_MESSAGE_SIZE:
            raise ProtocolError(f'Message too large ({len(data)} bytes)')

        try:
            raw = json.loads(bytes(data).decode('utf-8'),
                             object_pairs_hook=cls._reject_duplicate_keys,
                             parse_constant=cls._reject_constant)
        except ProtocolError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
            raise ProtocolError('Message is not valid JSON') from error

        if not isinstance(raw, dict):
            raise ProtocolError('Message must be a JSON object')

        cmd = raw.pop('cmd', None)
        if not isinstance(cmd, str):
            raise ProtocolError("Message has no 'cmd' string")
        schema: dict[str, Field] = cls._get_schema(cmd)

        if expected is not None:
            allowed: set[str] = {expected} if isinstance(expected, str) else set(expected)
            if cmd not in allowed:
                raise ProtocolError(f"Unexpected command '{cmd}'")

        cls._check_field_names(schema, raw)

        # InitDiffieHellman names its own curve; use it if the caller has no curve yet
        if ec is None and 'curve_name' in raw:
            ec = cls._curve(cls._decode_curve_name('curve_name', raw['curve_name']))

        message: dict = {'cmd': cmd}
        for name, value in raw.items():
            message[name] = cls._decode_value(schema[name], name, value, ec)
        return message

    #####################################################################################
    # HANDSHAKE
    @staticmethod
    def server_hello_signed_data(ec: EllipticCurve, document: bytes, client_ephemeral_public: Point,
                                 server_ephemeral_public: Point) -> bytes:
        '''What the server signs in its ServerHello, and the client checks the signature against.

        The document alone isn't enough: it says nothing about the keys the connection's encryption
        is made from, so a man in the middle could reuse a real ServerHello's signature with his own
        ephemeral key. Signing both ephemeral keys ties the signature to this one handshake (the
        client's key is new every time), and the curve name stops it being read on another curve.
        Points are encoded at a fixed length for the curve, so the parts can't run into each other.'''
        curve_name: bytes = ec.name.encode('ascii')
        return (document + len(curve_name).to_bytes(1, 'big') + curve_name
                + ec.encode_point(client_ephemeral_public) + ec.encode_point(server_ephemeral_public))

    @staticmethod
    def prekey_signed_data(ec: EllipticCurve, requester_uid: str, opk: bytes, pqpk: bytes) -> bytes:
        '''What Bob signs in SharePrekeys, and Alice checks the signature in PrekeyBundle against.

        In order: requester_uid (Alice's: one byte giving its length, then the uid in ASCII), the curve's
        name the same way, opk (the compressed point, a fixed length for the curve), then
        kem.for_curve(ec.name).signed_data(pqpk) (which starts with the KEM's name and its length).

        One signature covers both keys, so neither can be swapped on its own. Alice's uid ties them to the
        one chat they were made for: the server can't give keys Bob made for Carol to Alice.'''
        uid_and_length = len(requester_uid).to_bytes(1) + requester_uid.encode()
        curve_and_length = len(ec.name.encode()).to_bytes(1) + ec.name.encode()
        kem_doc = kem.for_curve(ec.name).signed_data(pqpk)
        return uid_and_length + curve_and_length + opk + kem_doc

    #####################################################################################
    # DESCRIBING MESSAGES (FOR LOGS)
    _LOGGABLE_NAME = re.compile(r'[a-z0-9-]{1,64}|P-\d{3}')  # uids and curve names: nothing that could mess up a terminal

    @classmethod
    def describe(cls, data: bytes) -> str:
        '''A short, readable summary of a message for logs, like a repr: LoginUID(uid=spot-zero-window).
        Keys and signatures are summarised, and secret fields (passwords) are never shown. A message
        that isn't a known command shows as text if it's short plain text ("Login Successful"), and
        otherwise just by its size, e.g. a relayed end-to-end encrypted message.

        For logging anything received, so it never raises, and it doesn't validate the message: a
        field that's invalid shows as <invalid>.'''
        try:
            raw = json.loads(bytes(data).decode('utf-8'))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raw = None
        if isinstance(raw, dict) and raw.get('cmd') in cls.SCHEMAS:
            schema: dict[str, Field] = cls.SCHEMAS[raw['cmd']]
            fields: str = ', '.join(f'{name}={cls._describe_field(spec, raw[name])}'
                                    for name, spec in schema.items() if name in raw)
            return f"{raw['cmd']}({fields})"

        if 0 < len(data) <= 64 and all(0x20 <= byte < 0x7f for byte in data):  # printable ASCII only
            return f'"{bytes(data).decode("ascii")}"'
        return f'<{len(data):,} bytes>'

    @classmethod
    def _describe_field(cls, spec: Field, value) -> str:
        if spec.secret:
            return '<hidden>'
        match spec.kind:
            case 'uid' | 'curve':
                return value if isinstance(value, str) and cls._LOGGABLE_NAME.fullmatch(value) else '<invalid>'
            case 'str':
                return f'<{len(value)} characters>' if isinstance(value, str) else '<invalid>'
            case 'bytes' | 'kem_ciphertext':
                try:
                    return f'<{len(b64decode(value, validate=True)):,} bytes>'
                except (TypeError, ValueError):
                    return '<invalid>'
            case 'signature':
                return '<signature>'
            case 'point' | 'compressed_point':
                return '<key>'
            case 'curve_bytes_map':
                return f'<{len(value)} keys>' if isinstance(value, dict) else '<invalid>'
            case 'kem_public':
                return '<key>'
        return '<…>'

    #####################################################################################
    # ENVELOPE
    @classmethod
    def pack_envelope(cls, uid: str, payload: bytes) -> bytes:
        '''Packs the (uid, payload) pair that wraps every message on the wire.
        uid is the recipient when sending to the server, and the sender when the server relays.'''
        cls._validate_uid('uid', uid, allow_server=True)
        if not isinstance(payload, (bytes, bytearray)):
            raise ProtocolError('Envelope payload must be bytes')
        encoded_uid: bytes = uid.encode('ascii')
        return len(encoded_uid).to_bytes(1, 'big') + encoded_uid + bytes(payload)

    @classmethod
    def unpack_envelope(cls, data: bytes) -> tuple[str, bytes]:
        '''Splits envelope bytes into (uid, payload), validating the uid.'''
        if not isinstance(data, (bytes, bytearray)) or len(data) < 1:
            raise ProtocolError('Envelope too short')
        uid_length: int = data[0]
        if not 1 <= uid_length <= cls.MAX_UID_LENGTH or len(data) < 1 + uid_length:
            raise ProtocolError('Envelope uid has an invalid length')
        try:
            uid: str = bytes(data[1:1 + uid_length]).decode('ascii')
        except UnicodeDecodeError as error:
            raise ProtocolError('Envelope uid is not ASCII') from error
        cls._validate_uid('uid', uid, allow_server=True)
        return uid, bytes(data[1 + uid_length:])

    #####################################################################################
    # UNIQUE IDS
    @classmethod
    def is_user_uid(cls, uid: str) -> bool:
        '''Whether uid is a user's unique ID, exactly as it's sent: UID_WORD_COUNT list words in lowercase,
        joined by UID_SEPARATOR.'''
        words: list[str] = uid.split(cls.UID_SEPARATOR)
        return len(words) == cls.UID_WORD_COUNT and all(word in word_set() for word in words)

    @classmethod
    def normalize_uid(cls, text: str) -> str:
        '''A unique ID as people might type or paste it ('Maple Orbit Tunnel', 'maple_orbit-tunnel.')
        in the form it's sent in ('maple-orbit-tunnel'). The result still has to be checked.'''
        return cls.UID_SEPARATOR.join(re.findall(r'[a-z]+', text.lower()))

    @classmethod
    def uid_problem(cls, uid: str) -> str:
        '''What's wrong with a (normalized) unique ID, in words for the user, or '' if nothing is.'''
        words: list[str] = [word for word in uid.split(cls.UID_SEPARATOR) if word]
        if not words:
            return 'enter its three words'
        if len(words) != cls.UID_WORD_COUNT:
            return f"it has {len(words)} word{'s' if len(words) != 1 else ''}, but unique IDs have three"
        for word in words:
            if word not in word_set():
                # No two words on the list start with the same four letters, so those usually find the one meant
                meant: list[str] = [listed for listed in load_words() if len(word) >= 4 and listed[:4] == word[:4]]
                hint: str = f" (did you mean '{meant[0]}'?)" if meant else ''
                return f"'{word}' isn't one of the words unique IDs are made from{hint}"
        return ''

    #####################################################################################
    # SCHEMA HELPERS
    @classmethod
    def _get_schema(cls, cmd: str) -> dict[str, Field]:
        if cmd not in cls.SCHEMAS:
            raise ProtocolError(f"Unknown command '{cmd}'")
        return cls.SCHEMAS[cmd]

    @staticmethod
    def _check_field_names(schema: dict[str, Field], fields: dict) -> None:
        unexpected: set[str] = set(fields) - set(schema)
        if unexpected:
            raise ProtocolError(f'Unexpected field(s): {", ".join(sorted(unexpected))}')
        missing: list[str] = [name for name, spec in schema.items() if spec.required and name not in fields]
        if missing:
            raise ProtocolError(f'Missing field(s): {", ".join(missing)}')

    @staticmethod
    def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ProtocolError(f"Duplicate key '{key}'")
            result[key] = value
        return result

    @staticmethod
    def _reject_constant(name: str):
        raise ProtocolError(f'Invalid JSON constant {name}')

    @staticmethod
    @cache
    def _curve(name: str) -> EllipticCurve:
        return EllipticCurve(name)

    #####################################################################################
    # ENCODING VALUES
    @classmethod
    def _encode_value(cls, spec: Field, name: str, value):
        match spec.kind:
            case 'str' | 'uid' | 'curve':
                if not isinstance(value, str):
                    raise ProtocolError(f"'{name}' must be a str")
                return value
            case 'bytes' | 'signature' | 'compressed_point' | 'kem_public' | 'kem_ciphertext':
                return cls._encode_bytes(name, value)
            case 'point':
                return cls._encode_point(name, value)
            case 'point_list':
                if not isinstance(value, (list, tuple)):
                    raise ProtocolError(f"'{name}' must be a list of points")
                return [cls._encode_point(name, point) for point in value]
            case 'curve_bytes_map':
                if not isinstance(value, dict):
                    raise ProtocolError(f"'{name}' must be a dict")
                return {curve: cls._encode_bytes(f'{name}[{curve}]', raw) for curve, raw in value.items()}
        raise ProtocolError(f"Unknown field kind '{spec.kind}'")  # a bug in SCHEMAS

    @staticmethod
    def _encode_bytes(name: str, value) -> str:
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f"'{name}' must be bytes")
        return b64encode(value).decode('ascii')

    @staticmethod
    def _encode_point(name: str, point: Point) -> list[str]:
        if not isinstance(point, Point):
            raise ProtocolError(f"'{name}' must be a valid Point object.")
        return [format(point.x, 'x'), format(point.y, 'x')]  # return as list of x and y as hex

    #####################################################################################
    # DECODING AND VALIDATING VALUES
    @classmethod
    def _decode_value(cls, spec: Field, name: str, value, ec: EllipticCurve | None):
        match spec.kind:
            case 'str':
                if not isinstance(value, str):
                    raise ProtocolError(f"'{name}' must be a string")
                if spec.max_len is not None and len(value) > spec.max_len:
                    raise ProtocolError(f"'{name}' is too long")
                return value

            case 'uid':
                return cls._validate_uid(name, value, allow_server=False)

            case 'curve':
                return cls._decode_curve_name(name, value)

            case 'bytes':
                raw: bytes = cls._decode_bytes(name, value)
                if spec.length is not None and len(raw) != spec.length:
                    raise ProtocolError(f"'{name}' must be {spec.length} bytes")
                if spec.max_len is not None and len(raw) > spec.max_len:
                    raise ProtocolError(f"'{name}' is too long")
                return raw

            case 'signature':
                return cls._decode_signature(name, value, cls._require_curve(name, ec))

            case 'compressed_point':
                return cls._decode_compressed_point(name, value, cls._require_curve(name, ec))

            case 'point':
                return cls._decode_point(name, value, cls._require_curve(name, ec))

            case 'point_list':
                ec = cls._require_curve(name, ec)
                if not isinstance(value, list):
                    raise ProtocolError(f"'{name}' must be a list")
                if spec.max_len is not None and len(value) > spec.max_len:
                    raise ProtocolError(f"'{name}' has too many items")
                return [cls._decode_point(f'{name}[{i}]', item, ec) for i, item in enumerate(value)]

            case 'curve_bytes_map':
                if not isinstance(value, dict) or set(value) != set(cls.SUPPORTED_CURVES):
                    raise ProtocolError(f"'{name}' must map exactly these curves: {', '.join(cls.SUPPORTED_CURVES)}")
                return {curve: cls._decode_compressed_point(f'{name}[{curve}]', raw, cls._curve(curve))
                        for curve, raw in value.items()}

            case 'kem_public':
                return cls._decode_kem_public(name, value, cls._require_curve(name, ec))

            case 'kem_ciphertext':
                return cls._decode_kem_ciphertext(name, value, cls._require_curve(name, ec))


        raise ProtocolError(f"Unknown field kind '{spec.kind}'")  # a bug in SCHEMAS

    @staticmethod
    def _require_curve(name: str, ec: EllipticCurve | None) -> EllipticCurve:
        if ec is None:
            raise ProtocolError(f"Cannot validate '{name}' without knowing the curve")
        return ec

    @classmethod
    def _validate_uid(cls, name: str, value, allow_server: bool) -> str:
        if not isinstance(value, str):
            raise ProtocolError(f"'{name}' must be a string")
        if value == cls.SERVER_UID:
            if not allow_server:
                raise ProtocolError(f"'{name}' cannot be the server's uid")
            return value
        if not cls.is_user_uid(value):
            raise ProtocolError(f"'{name}' must be {cls.UID_WORD_COUNT} words from the word list, "
                                f"joined by '{cls.UID_SEPARATOR}'")
        return value

    @classmethod
    def _decode_curve_name(cls, name: str, value) -> str:
        if value not in cls.SUPPORTED_CURVES:
            raise ProtocolError(f"'{name}' must be one of: {', '.join(cls.SUPPORTED_CURVES)}")
        return value

    @staticmethod
    def _decode_bytes(name: str, value) -> bytes:
        if not isinstance(value, str):
            raise ProtocolError(f"'{name}' must be a base64 string")
        try:
            return b64decode(value, validate=True)
        except (Base64Error, ValueError) as error:
            raise ProtocolError(f"'{name}' is not valid base64") from error

    @classmethod
    def _decode_point(cls, name: str, value, ec: EllipticCurve) -> Point:
        if (not isinstance(value, list)
            or len(value) != 2
            or not all(isinstance(c, str) and cls._HEX_COORDINATE.fullmatch(c) for c in value)):
            raise ProtocolError(f"'{name}' must be a pair of lowercase hex strings")

        try:
            return Point(int(value[0], 16), int(value[1], 16), ec)
        except ValueError as error:
            raise ProtocolError(f"'{name}' is not a point on {ec.name}") from error

    @classmethod
    def _decode_compressed_point(cls, name: str, value, ec: EllipticCurve) -> bytes:
        '''Checks the bytes are a valid compressed point, and returns the bytes unchanged
        (that's the form the rest of the code expects for these fields).'''
        raw: bytes = cls._decode_bytes(name, value)

        if len(raw) != ec.cpwps or raw[0] not in (2, 3):
            raise ProtocolError(f"'{name}' is not a compressed point on {ec.name}")
        
        if int.from_bytes(raw[1:], 'big') >= ec.p:
            raise ProtocolError(f"'{name}' is not a compressed point on {ec.name}")

        try:
            # decompress_point fails (AssertionError in modsqrt) when x has no square root
            _ = Point.decompress(raw, ec)
        except Exception as error:
            raise ProtocolError(f"'{name}' is not a compressed point on {ec.name}") from error
        return raw

    @classmethod
    def _decode_signature(cls, name: str, value, ec: EllipticCurve):
        '''Decodes the base64, checks if the signature size is correct, and then returns the
        decoded signature.'''
        signature = cls._decode_bytes(name, value)

        if len(signature) != ec.signature_size:
            raise ProtocolError(f"'{name}' must be {ec.signature_size} bytes")
        
        return signature

    @classmethod
    def _decode_kem_public(cls, name: str, value, ec: EllipticCurve) -> bytes:
        '''Decodes the base64, and checks it with kem.for_curve(ec.name).check_encapsulation_key: the
        KEM's version of checking a point is on the curve. Returns the bytes.'''
        ek: bytes = cls._decode_bytes(name, value)

        if not kem.for_curve(ec.name).check_encapsulation_key(ek):
            raise ProtocolError(f"'{name}' is not a valid encapsulation key.")

        return ek

    @classmethod
    def _decode_kem_ciphertext(cls, name: str, value, ec: EllipticCurve) -> bytes:
        '''Decodes the base64, and checks it's exactly the ciphertext size for ec's level.'''
        ciphertext: bytes = cls._decode_bytes(name, value)

        required_ciphertext_size = kem.for_curve(ec.name).ciphertext_size
        if len(ciphertext) != required_ciphertext_size:
            raise ProtocolError(f"'{name}' is not the correct length. {len(ciphertext)} != {required_ciphertext_size}")

        return ciphertext
