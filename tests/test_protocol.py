'''Tests for protocol.py. Run from the project root: python3 -m unittest tests.test_protocol'''

# Python Imports
import json
import os
import pickle
import unittest
from base64 import b64encode
from secrets import token_bytes

from crypto import kem
from crypto.ec.elliptic_curves import EllipticCurve

# Local Imports
from protocol import Protocol, ProtocolError


class Exploit:
    '''A pickle payload that would run a shell command when unpickled.'''
    def __reduce__(self):
        return (os.system, ('echo PWNED',))


class TestProtocol(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.ec = EllipticCurve('P-256')
        cls.keys = cls.ec.generate_key_pair()
        cls.other = cls.ec.generate_key_pair()
        cls.signature = cls.ec.sign(b'document', cls.keys.private)
        cls.public_iks = {}
        for name in Protocol.SUPPORTED_CURVES:
            ec = EllipticCurve(name)
            cls.public_iks[name] = ec.encode_point(ec.generate_key_pair().public)
        cls.kem = kem.for_curve('P-256')
        cls.kem_ek, _ = cls.kem.keygen()
        cls.kem_c = token_bytes(cls.kem.ciphertext_size)  # only its length is checked
        cls.init_kem = {'prekey_id': kem.key_id(cls.kem_ek), 'KEM_ciphertext': cls.kem_c}  # X3DHInit's KEM fields

    def round_trip(self, cmd: str, ec=None, **fields) -> dict:
        decoded = Protocol.decode(Protocol.encode(cmd, **fields), ec)
        self.assertEqual(decoded, {'cmd': cmd, **fields})
        return decoded

    def raw(self, message: dict) -> bytes:
        return json.dumps(message).encode()

    #####################################################################################
    # ROUND TRIPS: every message type survives encode -> decode unchanged
    def test_round_trip_every_message(self):
        ec, keys, sig = self.ec, self.keys, self.signature
        self.round_trip('InitDiffieHellman', curve_name='P-256', client_ephemeral_public=keys.public)
        self.round_trip('ServerHello', ec, server_keys=self.public_iks, public_EKs=self.other.public,
                        document=token_bytes(32), signature=sig)
        self.round_trip('RegisterUID')
        self.round_trip('RegisterPassword', salt=token_bytes(16), hashed_password=token_bytes(64),
                        public_IKs=self.public_iks)
        self.round_trip('LoginUID', uid='maple-orbit-tunnel')
        self.round_trip('LoginPassword', password='correct horse battery staple ✓')
        self.round_trip('QueryUID', uid='maple-orbit-tunnel')
        self.round_trip('EstablishConnection', peer_uid='maple-orbit-tunnel')
        self.round_trip('PrekeyRequest', peer_uid='maple-orbit-tunnel')
        self.round_trip('SharePrekeys', ec, peer_uid='maple-orbit-tunnel', OPK=ec.encode_point(self.other.public),
                        PQPK=self.kem_ek, signature=sig)
        self.round_trip('PrekeyBundle', ec, peer_uid='maple-orbit-tunnel', IPK=ec.encode_point(keys.public),
                        OPK=ec.encode_point(self.other.public), PQPK=self.kem_ek, signature=sig)
        self.round_trip('X3DHInit', ec, IPKa=keys.public, EPKa=self.other.public,
                        ciphertext=token_bytes(100), **self.init_kem)

    def test_every_supported_curve(self):
        for name in Protocol.SUPPORTED_CURVES:
            with self.subTest(curve=name):
                ec = EllipticCurve(name)
                self.round_trip('InitDiffieHellman', curve_name=name,
                                client_ephemeral_public=ec.generate_key_pair().public)

    def test_envelope_round_trip(self):
        for uid in ('maple-orbit-tunnel', Protocol.SERVER_UID):
            for payload in (b'', b'hello', token_bytes(10_000)):
                self.assertEqual(Protocol.unpack_envelope(Protocol.pack_envelope(uid, payload)), (uid, payload))

    #####################################################################################
    # ATTACKS AND MALFORMED INPUT
    def test_pickle_payload_rejected_without_running(self):
        for payload in (pickle.dumps(Exploit()), pickle.dumps({'cmd': 'RegisterUID'})):
            with self.assertRaises(ProtocolError):
                Protocol.decode(payload)

    def test_invalid_curve_point_rejected(self):
        x, y = self.keys.public.x, self.keys.public.y
        for bad in ([format(x, 'x'), format(y + 1, 'x')],                 # off the curve
                    [format(x + self.ec.p, 'x'), format(y, 'x')],     # coordinate >= p
                    [format(x, 'x')],                                     # wrong length
                    ['-1', '-1'], ['0x1f', '2'], ['ABC', 'def'], [1, 2]):  # bad hex / not strings
            with self.subTest(point=bad), self.assertRaises(ProtocolError):
                Protocol.decode(self.raw({'cmd': 'InitDiffieHellman', 'curve_name': 'P-256',
                                          'client_ephemeral_public': bad}))

    def test_invalid_compressed_point_rejected(self):
        good = self.ec.encode_point(self.keys.public)
        # find an x with no square root, so the "point" doesn't exist on the curve
        not_on_curve = next(b'\x02' + x.to_bytes(32, 'big') for x in range(2, 100)
                            if pow(x**3 + self.ec.a*x + self.ec.b, (self.ec.p - 1) // 2, self.ec.p) != 1)
        for bad in (good[:-1], b'\x04' + good[1:], not_on_curve):
            with self.subTest(point=bad), self.assertRaises(ProtocolError):
                Protocol.decode(self.raw({'cmd': 'PrekeyBundle', 'peer_uid': 'maple-orbit-tunnel', 'IPK': b64encode(bad).decode(),
                                          'OPK': b64encode(good).decode(),
                                          'PQPK': b64encode(self.kem_ek).decode(),
                                          'signature': b64encode(self.signature).decode()}), self.ec)

    def test_schema_violations_rejected(self):
        uid = 'maple-orbit-tunnel'
        cases = {
            'not an object': [1, 2, 3],
            'no cmd': {'uid': uid},
            'unknown cmd': {'cmd': 'DeleteEverything'},
            'missing field': {'cmd': 'QueryUID'},
            'extra field': {'cmd': 'QueryUID', 'uid': uid, 'admin': True},
            'wrong type': {'cmd': 'LoginPassword', 'password': 12345},
            'uid too short': {'cmd': 'QueryUID', 'uid': 'abc'},
            'uid bad chars': {'cmd': 'QueryUID', 'uid': 'ABCDEFGH12345678'},
            'server uid as peer': {'cmd': 'EstablishConnection', 'peer_uid': Protocol.SERVER_UID},
            'unsupported curve': {'cmd': 'InitDiffieHellman', 'curve_name': 'Curve25519',
                                  'client_ephemeral_public': ['1', '2']},
            'bad base64': {'cmd': 'RegisterPassword', 'salt': 'not base64!!', 'hashed_password': '',
                           'public_IKs': {}},
            'password too long': {'cmd': 'LoginPassword', 'password': 'a' * 2000},
        }
        for description, message in cases.items():
            with self.subTest(description), self.assertRaises(ProtocolError):
                Protocol.decode(self.raw(message), self.ec)

    def test_wrong_lengths_rejected(self):
        with self.assertRaises(ProtocolError):  # salt must be 16 bytes
            Protocol.decode(Protocol.encode('RegisterPassword', salt=token_bytes(15),
                                            hashed_password=token_bytes(64), public_IKs=self.public_iks))
        with self.assertRaises(ProtocolError):  # public_IKs must cover every curve
            Protocol.decode(Protocol.encode('RegisterPassword', salt=token_bytes(16),
                                            hashed_password=token_bytes(64),
                                            public_IKs={'P-256': self.public_iks['P-256']}))
        with self.assertRaises(ProtocolError):  # signature size depends on the curve
            Protocol.decode(Protocol.encode('ServerHello', server_keys=self.public_iks,
                                            public_EKs=self.keys.public, document=token_bytes(32),
                                            signature=self.signature[:-1]), self.ec)
        with self.assertRaises(ProtocolError):  # server_keys must cover every curve
            Protocol.decode(Protocol.encode('ServerHello', server_keys={'P-256': self.public_iks['P-256']},
                                            public_EKs=self.keys.public, document=token_bytes(32),
                                            signature=self.signature), self.ec)

    def test_malformed_json_rejected(self):
        for data in (b'', b'{', b'\xff\xfe', b'{"cmd": NaN}', b'[' * 100_000,
                     b'{"cmd": "QueryUID", "uid": "maple-orbit-tunnel", "uid": "maple-orbit-tunnel"}',
                     b' ' * (Protocol.MAX_MESSAGE_SIZE + 1)):
            with self.subTest(data=data[:20]), self.assertRaises(ProtocolError):
                Protocol.decode(data)

    def test_expected_command_enforced(self):
        data = Protocol.encode('QueryUID', uid='maple-orbit-tunnel')
        self.assertEqual(Protocol.decode(data, expected={'QueryUID', 'LoginUID'})['cmd'], 'QueryUID')
        with self.assertRaises(ProtocolError):
            Protocol.decode(data, expected='ServerHello')

    def test_points_need_a_curve(self):
        data = Protocol.encode('X3DHInit', IPKa=self.keys.public, EPKa=self.keys.public, ciphertext=b'x', **self.init_kem)
        with self.assertRaises(ProtocolError):
            Protocol.decode(data)  # no ec given and the message doesn't name one

    #####################################################################################
    # KEM FIELDS
    def share_prekeys(self, **changed) -> dict:
        '''A SharePrekeys as JSON, with the fields in changed replaced (already in their JSON form).'''
        message = json.loads(Protocol.encode('SharePrekeys', peer_uid='maple-orbit-tunnel',
                                             OPK=self.ec.encode_point(self.other.public), PQPK=self.kem_ek,
                                             signature=self.signature))
        return {**message, **changed}

    def test_kem_public_keys_are_checked(self):
        b64 = lambda data: b64encode(data).decode()
        too_big = bytearray(self.kem_ek)
        too_big[0], too_big[1] = 0xFF, too_big[1] | 0x0F  # an ML-KEM coefficient of 4095, not below q
        p384_ek, _ = kem.for_curve('P-384').keygen()
        for description, ek in {'one byte short': b64(self.kem_ek[:-1]), 'one byte long': b64(self.kem_ek + b'\x00'),
                                'another level': b64(p384_ek), 'fails the ML-KEM check': b64(bytes(too_big)),
                                'not base64': '!!', 'not a string': 12}.items():
            with self.subTest(description), self.assertRaises(ProtocolError):
                Protocol.decode(self.raw(self.share_prekeys(PQPK=ek)), self.ec)

    def test_kem_ciphertexts_are_checked(self):
        message = json.loads(Protocol.encode('X3DHInit', IPKa=self.keys.public, EPKa=self.keys.public,
                                             ciphertext=b'x', **self.init_kem))
        for description, c in {'one byte short': b64encode(self.kem_c[:-1]).decode(),
                               'one byte long': b64encode(self.kem_c + b'\x00').decode(),
                               'not base64': '!!', 'not a string': None}.items():
            with self.subTest(description), self.assertRaises(ProtocolError):
                Protocol.decode(self.raw({**message, 'KEM_ciphertext': c}), self.ec)
        with self.assertRaises(ProtocolError):  # the id is a SHA3-256 hash
            Protocol.decode(self.raw({**message, 'prekey_id': b64encode(bytes(31)).decode()}), self.ec)

    def test_prekey_signed_data(self):
        opk: bytes = self.ec.encode_point(self.other.public)
        uid, name = b'maple-orbit-tunnel', b'P-256'
        signed = Protocol.prekey_signed_data(self.ec, 'maple-orbit-tunnel', opk, self.kem_ek)
        self.assertEqual(signed, bytes([len(uid)]) + uid + bytes([len(name)]) + name + opk
                         + self.kem.signed_data(self.kem_ek))

        other_ek, _ = self.kem.keygen()
        p384 = EllipticCurve('P-384')
        for description, different in {
                'another requester': Protocol.prekey_signed_data(self.ec, 'garden-castle-ocean', opk, self.kem_ek),
                'another OPK': Protocol.prekey_signed_data(self.ec, 'maple-orbit-tunnel',
                                                           self.ec.encode_point(self.keys.public), self.kem_ek),
                'another PQPK': Protocol.prekey_signed_data(self.ec, 'maple-orbit-tunnel', opk, other_ek),
                'another curve': Protocol.prekey_signed_data(p384, 'maple-orbit-tunnel',
                                                             p384.encode_point(p384.generate_key_pair().public),
                                                             kem.for_curve('P-384').keygen()[0])}.items():
            with self.subTest(description):
                self.assertNotEqual(different, signed)

    def test_the_largest_messages_fit(self):
        ec, hybrid = EllipticCurve('P-521'), kem.for_curve('P-521')
        keys = ec.generate_key_pair()
        ek, _ = hybrid.keygen()
        signature = ec.sign(b'prekeys', keys.private)
        for data in (Protocol.encode('PrekeyBundle', peer_uid='maple-orbit-tunnel', IPK=ec.encode_point(keys.public),
                                     OPK=ec.encode_point(keys.public), PQPK=ek, signature=signature),
                     Protocol.encode('X3DHInit', IPKa=keys.public, EPKa=keys.public, ciphertext=bytes(4096),
                                     prekey_id=kem.key_id(ek), KEM_ciphertext=bytes(hybrid.ciphertext_size))):
            self.assertLessEqual(len(data), Protocol.MAX_MESSAGE_SIZE)
            Protocol.decode(data, ec)

    def test_encode_rejects_bad_input(self):
        with self.assertRaises(ProtocolError):
            Protocol.encode('NoSuchCommand')
        with self.assertRaises(ProtocolError):
            Protocol.encode('QueryUID')  # missing uid
        with self.assertRaises(ProtocolError):
            Protocol.encode('LoginPassword', password=b'bytes not str')
        with self.assertRaises(ProtocolError):
            Protocol.encode('X3DHInit', IPKa=(1, 2, 3), EPKa=self.keys.public, ciphertext=b'', **self.init_kem)
        with self.assertRaises(ProtocolError):
            Protocol.encode('SharePrekeys', peer_uid='maple-orbit-tunnel', OPK=self.ec.encode_point(self.other.public),
                            PQPK='not bytes', signature=self.signature)

    def test_envelope_rejects_bad_input(self):
        for data in (b'', b'\x00payload',  # no uid
                     b'\x12maple-orbit',  # shorter than its length says
                     b'\x12' + b'\xff' * 18,  # not ASCII
                     b'\x05abcdepayload',  # not three list words
                     b'abcdefgh12345678payload'):  # the old fixed-length layout
            with self.subTest(data=data), self.assertRaises(ProtocolError):
                Protocol.unpack_envelope(data)
        for uid in ('not a uid', 'maple-orbit', 'Maple-orbit-tunnel', 'maple orbit tunnel', 'maple-orbit-tunnel-zoo',
                    'maple-orbit-tunnle', '', 'x' * 100):
            with self.subTest(uid=uid), self.assertRaises(ProtocolError):
                Protocol.pack_envelope(uid, b'payload')

    def test_typed_uids_are_tidied_and_explained(self):
        for typed in ('maple-orbit-tunnel', '  Maple Orbit Tunnel ', 'maple_orbit, tunnel.', 'MAPLE\norbit--tunnel'):
            with self.subTest(typed=typed):
                self.assertEqual(Protocol.normalize_uid(typed), 'maple-orbit-tunnel')
        self.assertEqual(Protocol.uid_problem('maple-orbit-tunnel'), '')
        self.assertEqual(Protocol.uid_problem(''), 'enter its three words')
        self.assertIn('has 1 word,', Protocol.uid_problem('maple'))
        self.assertIn('has 4 words', Protocol.uid_problem('maple-orbit-tunnel-zoo'))
        self.assertIn("did you mean 'tunnel'", Protocol.uid_problem('maple-orbit-tunnle'))
        self.assertNotIn('did you mean', Protocol.uid_problem('maple-orbit-qqqq'))
        self.assertTrue(Protocol.uid_problem(Protocol.SERVER_UID))  # no one can enter the server's uid


if __name__ == '__main__':
    unittest.main()
