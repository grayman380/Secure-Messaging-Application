'''
Author: Ben Ross
Date: 25/12/21
Outline:
This file holds the client's side of the application: the Client class, which
talks to the server (connecting, registering, logging in, finding peers and
opening conversations), and the entry point that starts the terminal UI.

Client has no user interface of its own. Its methods block while they wait for
the server, so the UI calls them from background threads, and they raise
ClientError with a message to show the user when something goes wrong.
'''

# Python Imports
import json
import os
import shutil
import socket
import time
from argparse import ArgumentParser
from collections.abc import Callable
from hashlib import pbkdf2_hmac
from secrets import compare_digest, token_bytes
from threading import Lock, Thread

# Local Imports
from connections import Connection, OneTimePrekeys, Peer, make_one_time_prekeys
from crypto import kem
from crypto.aes.aes import aes_encrypt
from crypto.ec.elliptic_curves import EllipticCurve, EllipticCurveKeys, Point
from crypto.helpful_functions import int_to_bytes
from crypto.server_words import server_fingerprint, words_from_fingerprint
from paths import identity_keys_dir, load_settings, save_setting
from protocol import Protocol, ProtocolError
from receiver import Receiver

# Global Variables
SERVER_UID: str = Protocol.SERVER_UID
NOT_REGISTERED_HERE: str = ("That unique ID hasn't been registered on this computer. "
                            'You can only log in on the computer you registered on.')
SERVER_RESPONSE_TIMEOUT: float = 30.0  # seconds to wait for the server to answer a request
CONNECT_TIMEOUT: float = 10.0
DEFAULT_PORT: int = 6174
# Before identity keys were kept in the per-user data folder, they were kept here, next to the code
LEGACY_IDENTITY_KEYS_DIR: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'IdentityKeys')
# Prekey bundles also come from the server, but they're for the Connection that asked for them, not
# replies to the client's requests (a bundle can arrive late, after its connection stopped waiting)
PREKEY_BUNDLE_PREFIX: bytes = b'{"cmd":"PrekeyBundle"'


class ClientError(Exception):
    '''Something went wrong that the user should be told about. str(error) is the message to show.'''


def parse_host(text: str) -> str:
    '''Checks a server's host name or IP address, as typed. An IPv6 address may be written in
    brackets, as in [::1]. Raises ValueError with a message to show the user.'''
    host: str = text.strip()
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    if not host:
        raise ValueError("Enter the server's address.")
    if host.count(':') == 1:  # host:port (a bare IPv6 address has several colons)
        raise ValueError('Put the port in the Port box, not after the address.')
    if any(char.isspace() or char in '[]/' for char in host):
        raise ValueError("That address isn't valid.")
    return host


def parse_port(text: str) -> int:
    '''Checks a port number, as typed. Raises ValueError with a message to show the user.'''
    port: str = text.strip()
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError('The port must be a number from 1 to 65535.')
    return int(port)


def format_server_address(host: str, port: int) -> str:
    '''host:port, for messages. IPv6 addresses are put in brackets.'''
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


class Client:
    '''The main class for a client. Allows a user to login to the messaging application and
    open connections with other users.'''

    #####################################################################################
    # ADMINISTRATIVE METHODS
    def __init__(self, host: str, port: int) -> None:
        self.host: str = host
        self.port: int = port
        self.curve_name: str = ''  # the server chooses it: set by connect()

        self.uid: str = ''
        self.connections: list[Connection] = []
        self.shared_key: bytes = b''
        self.registered_this_session: bool = False
        self.receiver: Receiver | None = None
        self.sock: socket.socket | None = None
        self.server_fingerprint: bytes = b''  # set by connect(): see crypto/server_words.py
        self.server_words: list[str] = []
        # The private halves of prekeys this user made for chats others have asked to start. Shared with
        # every connection, so only ever changed in place: see connections.OneTimePrekeys
        self.one_time_prekeys: dict[bytes, OneTimePrekeys] = {}
        # Held while writing a message to the socket. The UI, the prekey thread and every connection send
        # from their own threads, and each message has to reach the socket whole
        self.send_lock: Lock = Lock()

    def connect(self, on_disconnect: Callable[[], None] | None = None) -> None:
        '''Connects to the server, starts receiving, and performs the initial key exchange.
        on_disconnect is called (from the receiver's thread) if the server later goes away.'''
        self.forget_server()  # nothing from an earlier connection may be used on this one
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT)
            self.sock.settimeout(None)
        except OSError as error:
            raise ClientError(f'Could not connect to the server at {self.host}:{self.port} '
                              f'({error.strerror or error}).') from error

        # Create and start receive thread
        # Not given on_disconnect yet: if the server drops the connection during the handshake,
        # connect() raises ClientError, rather than the app hearing that an established connection was lost
        self.receiver = Receiver(self.sock, self.connections)
        self.receiver.start()
        self.msg_queue: dict[str, list[bytes]] = self.receiver.msg_queue

        # Perform the initial Diffie-Hellman exchange. If it fails, disconnect, so connect() can be tried again
        try:
            self.initial_ecdhe_ecdsa()
        except Exception as error:
            self.disconnect()
            if isinstance(error, ClientError):
                raise
            raise ClientError(f'Could not set up a secure connection with the server ({error}).') from error
        self.receiver.shared_key = self.shared_key
        self.receiver.on_disconnect = on_disconnect
        self.receiver.on_prekey_request = self.answer_prekey_request

    #####################################################################################
    # CHECKING THE SERVER'S IDENTITY
    def server_identity(self) -> str:
        '''Whether the user has confirmed this server's words before. Call after connect().
        'new': never confirmed for this address. 'known': confirmed, and the server has the same
        keys. 'changed': confirmed, but the server's keys (and so its words) are different now.'''
        known: dict = load_settings().get('known_servers', {})
        saved: object = known.get(format_server_address(self.host, self.port)) if isinstance(known, dict) else None
        if not isinstance(saved, str):
            return 'new'
        return 'known' if compare_digest(saved, self.server_fingerprint.hex()) else 'changed'

    def trust_server(self) -> None:
        '''Remembers that the user has confirmed this server's words, for this address.'''
        known: object = load_settings().get('known_servers', {})
        known = known if isinstance(known, dict) else {}
        known[format_server_address(self.host, self.port)] = self.server_fingerprint.hex()
        save_setting('known_servers', known)

    def disconnect(self) -> None:
        '''Closes the connection to the server without telling anyone, e.g. after connecting failed.'''
        if self.receiver is not None:
            self.receiver.stop()
            self.receiver = None
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.forget_server()

    def forget_server(self) -> None:
        '''Drops what the last handshake set up. The shared key especially: send_data_to_server encrypts
        with it if it's set, and the next handshake's first message has to go unencrypted.'''
        self.shared_key = b''
        self.server_fingerprint = b''
        self.server_words = []
        self.one_time_prekeys.clear()  # made for the last server's users

    def close(self) -> None:
        '''Ends every conversation and disconnects from the server.'''
        for connection in list(self.connections):
            if connection.running:
                connection.kill_instance()
        if self.receiver is not None:
            self.receiver.stop()  # so the receiver stops quietly rather than reporting a lost server
        if self.sock is not None:
            self.sock.close()

    def is_uid_invalid(self, uid: str) -> str:
        '''Checks a unique ID, in the form Protocol.normalize_uid gives. Returns an empty string if
        it's valid, and what's wrong with it if it isn't.'''
        if error := Protocol.uid_problem(uid):
            return error

        if self.uid and self.uid == uid:  # check to see if you're requesting your own uid
            return 'Cannot enter your own unique ID'

        return ''  # valid

    @classmethod
    def has_identity_keys(cls, uid: str) -> bool:
        '''Whether this computer has the identity keys for uid, which are made when it registers.
        Without them it can't log in here: the keys never leave the computer they were made on.'''
        return os.path.exists(cls.identity_key_path(uid))

    @staticmethod
    def identity_key_path(uid: str) -> str:
        '''Where the identity keys for uid are kept on this computer. Keys saved by older versions
        of the app, next to the code, are copied here the first time they are needed.'''
        path: str = os.path.join(identity_keys_dir(), f'{uid}_IKs.json')
        legacy_path: str = os.path.join(LEGACY_IDENTITY_KEYS_DIR, f'{uid}_IKs.json')
        if not os.path.exists(path) and os.path.exists(legacy_path):
            shutil.copyfile(legacy_path, path)  # copied, not moved: the old file is left where it was
            os.chmod(path, 0o600)
        return path

    #####################################################################################
    # TALKING TO THE SERVER
    def send_data_to_server(self, data: bytes) -> None:
        '''Sends data to the server for control and setup purposes.
        Sends in an envelope addressed to the server's uid.'''
        if self.sock is None:
            raise ClientError('Not connected to the server.')
        envelope: bytes = Protocol.pack_envelope(SERVER_UID, data)
        encrypted_data: bytes = aes_encrypt(envelope, self.shared_key) if self.shared_key else envelope

        data_length: bytes = len(encrypted_data).to_bytes(4, 'big')
        try:
            with self.send_lock:
                self.sock.sendall(data_length + encrypted_data)
        except OSError as error:
            raise ClientError('Lost connection to the server.') from error

    def get_data_from_server(self, timeout: float = SERVER_RESPONSE_TIMEOUT) -> bytes:
        '''Waits for the next reply from the server and returns it. Prekey bundles are left for
        the connections that asked for them.'''
        if self.receiver is None:
            raise ClientError('Not connected to the server.')
        deadline: float = time.monotonic() + timeout

        while self.receiver.running:
            if (reply := self.next_reply()) is not None:
                self.msg_queue[SERVER_UID].remove(reply)  # by value: connections may remove bundles meanwhile
                return reply
            
            if time.monotonic() > deadline:
                raise ClientError('The server did not respond.')
            self.receiver.wait_for(lambda: self.next_reply() is not None)

        raise ClientError('Lost connection to the server.')

    def next_reply(self) -> bytes | None:
        '''The oldest message from the server that isn't a prekey bundle, if there is one.'''
        for message in list(self.msg_queue.get(SERVER_UID, [])):
            if not message.startswith(PREKEY_BUNDLE_PREFIX):
                return message
        return None

    #####################################################################################
    # ACCOUNT METHODS
    def login(self, uid: str, password: str) -> None:
        '''Logs in as uid. Raises ClientError if that isn't possible.'''
        uid = Protocol.normalize_uid(uid)
        if error := self.is_uid_invalid(uid):
            raise ClientError(f'That unique ID is invalid: {error}.')
        if not self.has_identity_keys(uid):  # the login screen checks this first, so normally never raised
            raise ClientError(NOT_REGISTERED_HERE)

        # Tell the server the uid the user is trying to log in as, then the password
        self.send_data_to_server(Protocol.encode('LoginUID', uid=uid))
        self.send_data_to_server(Protocol.encode('LoginPassword', password=password))

        if self.get_data_from_server().decode() != 'Login Successful':
            raise ClientError('Login failed. Check your unique ID and password. '
                              '(An ID that is already logged in somewhere else also cannot log in.)')

        self.uid = uid
        self.registered_this_session = False
        self.load_identity_key()

    def register(self, password: str) -> str:
        '''Registers a new account with the given password. Returns the unique ID the
        server generated for it. Raises ClientError if registration fails.'''
        # Request a uid that has not been previously registered. This becomes the user's uid
        self.send_data_to_server(Protocol.encode('RegisterUID'))
        uid: str = self.get_data_from_server().decode()
        if self.is_uid_invalid(uid):
            raise ClientError('The server sent back an invalid unique ID.')

        # Generate and save IK. They're private keys, so only this user may read the file
        key_dict: dict[str, dict[str, int]] = EllipticCurve.generate_keys_for_all_curves()
        with os.fdopen(os.open(self.identity_key_path(uid), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as file:
            json.dump(key_dict, file)

        # Salt and hash password, get compressed public keys
        salt: bytes = token_bytes(16)
        hashed_password: bytes = pbkdf2_hmac('sha3_512', password.encode(), salt, 100000)
        public_iks: dict[str, bytes] = {size: int_to_bytes(keys['CompressedPublic']) for size, keys in key_dict.items()}

        self.send_data_to_server(Protocol.encode('RegisterPassword', salt=salt, hashed_password=hashed_password,
                                                 public_IKs=public_iks))

        if self.get_data_from_server().decode() != 'Registration Successful':
            raise ClientError('Registration failed. Please try again.')

        self.uid = uid
        self.registered_this_session = True
        self.load_identity_key()
        return uid

    #####################################################################################
    # PEER METHODS
    def is_online(self, peer_uid: str) -> bool:
        '''Asks the server whether peer_uid is logged in right now.'''
        if error := self.is_uid_invalid(peer_uid):
            raise ClientError(f'That unique ID is invalid: {error}.')
        self.send_data_to_server(Protocol.encode('QueryUID', uid=peer_uid))
        return self.get_data_from_server() == b'online'

    def open_connection(self, peer: Peer, display: Callable[[str, str], None]) -> Connection:
        '''Creates a conversation with peer. Call establish() on it (from a background thread)
        to set up the secure session; until then nothing has been sent.'''
        return Connection(
            self.uid, self.sock, self.receiver, peer,
            self.shared_key, self.ec, self.IK, self.one_time_prekeys, self.connections,
            display=display, send_lock=self.send_lock
        )

    #####################################################################################
    # ENCRPYTION METHODS
    def initial_ecdhe_ecdsa(self):
        '''Ephemeral ECDH signed with ECDSA with the server'''
        # Use the curve the server chose. Everyone on a server uses its curve, so they can talk to each
        # other. A changed curve name can't weaken the handshake: it's part of what the server signs
        self.curve_name = Protocol.decode(self.get_data_from_server(), expected='ServerCurve')['curve_name']
        self.ec: EllipticCurve = EllipticCurve(self.curve_name)

        # Generate random integer and point on curve
        ephemeral_keys: EllipticCurveKeys = self.ec.generate_key_pair()

        # Send the curve name and ephemeral public key
        self.send_data_to_server(Protocol.encode('InitDiffieHellman', curve_name=self.curve_name,
                                                 client_ephemeral_public=ephemeral_keys.public))

        # Validate the server's response and unload it into the relevant data
        data_dict: dict = Protocol.decode(self.get_data_from_server(), self.ec, expected='ServerHello')
        server_keys: dict[str, bytes] = data_dict['server_keys']  # compressed points, one per curve
        public_iks: Point = self.ec.decode_point(server_keys[self.curve_name])
        public_eks: Point = data_dict['public_EKs']
        document: bytes = data_dict['document']
        signature: bytes = data_dict['signature']

        # Verify the signature, over the document and both ephemeral keys: this client's own (which it
        # knows is fresh) and the server's (which the shared key is about to be made from)
        signed_data: bytes = Protocol.server_hello_signed_data(self.ec, document, ephemeral_keys.public, public_eks)
        is_signature_valid: bool = self.ec.verify(signature, signed_data, public_iks)
        if not is_signature_valid:
            raise ClientError("The server's signature is invalid.")

        # The server has proved it holds these keys, so the words they give identify it
        self.server_fingerprint = server_fingerprint(server_keys)
        self.server_words = words_from_fingerprint(self.server_fingerprint)

        # Perform Diffie-Hellman and generate shared secret
        dh_output: bytes = self.ec.encode_point(ephemeral_keys.private * public_eks)
        self.shared_key: bytes = pbkdf2_hmac('sha3_256', dh_output, bytes(16), 100000)  # 256 bit key

    def load_identity_key(self) -> None:
        '''Loads the user's identity key for the server's curve from their identity keys file.'''
        with open(self.identity_key_path(self.uid), 'r') as file:
            key_from_file = json.load(file)[self.curve_name]
        self.IK: EllipticCurveKeys = EllipticCurveKeys(key_from_file['CompressedPublic'],
                                                       key_from_file['Private'], self.ec)

    def answer_prekey_request(self, data: bytes) -> None:
        '''Called by the receiver, on its own thread, with a PrekeyRequest from the server: someone (peer_uid)
        wants to start a chat with this user. Making the keys takes about 0.15 s at P-521 and the receiver
        has to keep receiving, so do the rest on a new daemon thread:

        1. Protocol.decode(data, self.ec, 'PrekeyRequest'). If it's invalid, ignore it
        2. keys, signature = make_one_time_prekeys(self.ec, self.IK, peer_uid)
        3. Remove any older entry made for the same peer_uid (they asked again, so it won't be used), then
           self.one_time_prekeys[kem.key_id(keys.PQPK[0])] = keys
        4. Send SharePrekeys: peer_uid, OPK (compressed), PQPK (the ek) and signature'''
        Thread(target=self._answer_prekey_request, args=(data,), daemon=True).start()

    def _answer_prekey_request(self, data: bytes) -> None:
        # 1: Decode the request. An invalid one is ignored: there's no one to tell
        try:
            data_dict: dict = Protocol.decode(data, self.ec, 'PrekeyRequest')
        except ProtocolError:
            return
        peer_uid: str = data_dict['peer_uid']

        # 2: Make one time prekeys
        keys, signature = make_one_time_prekeys(self.ec, self.IK, peer_uid)

        # 3: They asked again, so older prekeys made for them won't be used. A connection's bob_x3dh may
        # remove entries at the same time, so look through a copy
        for prekey_id, old_keys in list(self.one_time_prekeys.items()):
            if old_keys.peer_uid == peer_uid:
                self.one_time_prekeys.pop(prekey_id, None)
        self.one_time_prekeys[kem.key_id(keys.PQPK[0])] = keys

        # 4: Send them to the server, which passes them on to peer_uid along with this user's IK
        try:
            self.send_data_to_server(Protocol.encode('SharePrekeys', peer_uid=peer_uid,
                                                     OPK=self.ec.encode_point(keys.OPK.public),
                                                     PQPK=keys.PQPK[0], signature=signature))
        except ClientError:  # the connection dropped: the receiver reports that
            return


if __name__ == '__main__':
    parser: ArgumentParser = ArgumentParser(description='Messaging Application: Client')
    parser.add_argument('host', nargs='?', default='',
                        help="The server's address. If left out, the app asks for it (remembering the last one)")
    parser.add_argument('-p', metavar='PORT', type=int, default=DEFAULT_PORT,
                        help=f'TCP port (default {DEFAULT_PORT})')
    args = parser.parse_args()

    from terminal_ui import (
        MessengerApp,  # imported here so the Client class can be used without Textual
    )

    # With no host, host is '' and the app starts by asking for the server's address
    client: Client = Client(args.host, args.p)
    try:
        MessengerApp(client).run()
    finally:
        client.close()
