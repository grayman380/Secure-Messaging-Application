'''Tests for starting a chat: the X3DH with one-time prekeys Bob makes for each chat when asked, and a
HybridKem (ML-KEM and HQC) secret added to the Diffie-Hellman ones.
Alice and Bob are real Connections without a server: Bob's PrekeyBundle is made here as the server would
send it, and Alice's X3DHInit is handed to Bob directly.
Run from the project root: ./venv/bin/python -m unittest tests.test_pqxdh'''

# Python Imports
import unittest
from unittest import mock

# Local Imports
from connections import (
    Connection,
    OneTimePrekeys,
    Peer,
    SessionError,
    associated_data,
    make_one_time_prekeys,
    x3dh_shared_secret,
)
from crypto import kdf, kem
from crypto.aes.aes import InvalidTag
from crypto.ec.elliptic_curves import EllipticCurve, EllipticCurveKeys
from protocol import Protocol
from receiver import Receiver

EC = EllipticCurve('P-256')
KEM = kem.for_curve('P-256')
ALICE_UID, BOB_UID, CAROL_UID = 'apple-river-stone', 'cherry-window-violin', 'garden-castle-ocean'


def make_user(uid: str, peer_uid: str, IK: EllipticCurveKeys | None = None,
              one_time_prekeys: dict[bytes, OneTimePrekeys] | None = None) -> Connection:
    '''A Connection as Client.open_connection makes it, that records what it sends. Give IK and
    one_time_prekeys to make another connection for the same user.'''
    connection = Connection.__new__(Connection)
    connection.uid = uid
    connection.peer = Peer(peer_uid, 'Peer')
    connection.ec = EC
    connection.kem = KEM
    connection.receiver = Receiver(None, [])
    connection.running = True
    connection.to_resend = None
    connection.to_resend_size = 0
    connection.ratchet_lock = mock.MagicMock()
    connection.use_double_ratchet = False

    connection.IK = IK or EC.generate_key_pair()
    connection.EKa = EC.generate_key_pair()
    connection.one_time_prekeys = {} if one_time_prekeys is None else one_time_prekeys

    connection.sent = []
    connection.send_data = lambda data, sender='': connection.sent.append(data)
    return connection


class TestMakeOneTimePrekeys(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.IK = EC.generate_key_pair()
        cls.keys, cls.signature = make_one_time_prekeys(EC, cls.IK, ALICE_UID)

    def test_the_keys(self):
        self.assertIsInstance(self.keys, OneTimePrekeys)
        self.assertEqual(self.keys.peer_uid, ALICE_UID)
        self.assertEqual(len(self.keys.PQPK[0]), KEM.encapsulation_key_size)
        self.assertEqual(len(self.keys.PQPK[1]), KEM.decapsulation_key_size)
        self.assertEqual(self.keys.OPK.public, self.keys.OPK.private * EC.G)

    def test_the_signature_covers_both_keys_for_this_chat(self):
        signed = Protocol.prekey_signed_data(EC, ALICE_UID, EC.encode_point(self.keys.OPK.public), self.keys.PQPK[0])
        self.assertTrue(EC.verify(self.signature, signed, self.IK.public))
        for_carol = Protocol.prekey_signed_data(EC, CAROL_UID, EC.encode_point(self.keys.OPK.public), self.keys.PQPK[0])
        self.assertFalse(EC.verify(self.signature, for_carol, self.IK.public))

    def test_new_keys_every_time(self):
        again, _ = make_one_time_prekeys(EC, self.IK, ALICE_UID)
        self.assertNotEqual(again.OPK.public, self.keys.OPK.public)
        self.assertNotEqual(again.PQPK[0], self.keys.PQPK[0])


class TestKeyAgreement(unittest.TestCase):

    def setUp(self) -> None:
        self.alice = make_user(ALICE_UID, BOB_UID)
        self.bob = make_user(BOB_UID, ALICE_UID)

    def bob_answers(self, requester: str = ALICE_UID, signing_key: int | None = None) -> dict:
        '''Bob makes one-time prekeys for requester and keeps them, as answer_prekey_request does. Returns
        the PrekeyBundle the server makes from them, decoded as Alice gets it. Signed by Bob's IK unless
        signing_key is given.'''
        keys, signature = make_one_time_prekeys(EC, self.bob.IK, requester)
        self.bob.one_time_prekeys[kem.key_id(keys.PQPK[0])] = keys
        opk: bytes = EC.encode_point(keys.OPK.public)
        if signing_key is not None:
            signature = EC.sign(Protocol.prekey_signed_data(EC, requester, opk, keys.PQPK[0]), signing_key)
        data = Protocol.encode('PrekeyBundle', peer_uid=BOB_UID, IPK=EC.encode_point(self.bob.IK.public),
                               OPK=opk, PQPK=keys.PQPK[0], signature=signature)
        return Protocol.decode(data, EC, 'PrekeyBundle')

    def alice_starts(self, bundle: dict | None = None) -> dict:
        '''Alice runs her side. Returns the X3DHInit she sent, decoded as Bob gets it.'''
        self.alice.alice_x3dh(bundle or self.bob_answers())
        self.assertEqual(len(self.alice.sent), 1)
        return Protocol.decode(self.alice.sent[0], EC, 'X3DHInit')

    def assert_session_works(self, alice: Connection, bob: Connection) -> None:
        self.assertTrue(alice.use_double_ratchet and bob.use_double_ratchet)
        # Both bound the session to the same identities, Alice's first
        expected_ad = associated_data(EC, alice.IK.public, bob.IK.public)
        self.assertEqual(alice.double_ratchet.associated_data, expected_ad)
        self.assertEqual(bob.double_ratchet.associated_data, expected_ad)
        self.assertEqual(bob.double_ratchet.ratchet_decrypt(alice.double_ratchet.ratchet_encrypt(b'hello bob')),
                         b'hello bob')
        self.assertEqual(alice.double_ratchet.ratchet_decrypt(bob.double_ratchet.ratchet_encrypt(b'hello alice')),
                         b'hello alice')

    #####################################################################################
    # WORKING SESSIONS
    def test_a_chat_starts(self):
        bundle = self.bob_answers()
        init = self.alice_starts(bundle)
        self.assertEqual(init['prekey_id'], kem.key_id(bundle['PQPK']))
        self.assertEqual(len(init['KEM_ciphertext']), KEM.ciphertext_size)

        self.bob.bob_x3dh(init)
        self.assert_session_works(self.alice, self.bob)
        self.assertEqual(self.bob.one_time_prekeys, {})  # used up

    def test_two_chats_start_at_once(self):
        # Alice and Carol both ask Bob, so he holds two sets of keys, each for one of them
        carol = make_user(CAROL_UID, BOB_UID)
        bob_with_carol = make_user(BOB_UID, CAROL_UID, self.bob.IK, self.bob.one_time_prekeys)
        alices_bundle, carols_bundle = self.bob_answers(ALICE_UID), self.bob_answers(CAROL_UID)

        carol.alice_x3dh(carols_bundle)
        init_from_alice = self.alice_starts(alices_bundle)
        bob_with_carol.bob_x3dh(Protocol.decode(carol.sent[0], EC, 'X3DHInit'))
        self.bob.bob_x3dh(init_from_alice)

        self.assert_session_works(self.alice, self.bob)
        self.assert_session_works(carol, bob_with_carol)
        self.assertEqual(self.bob.one_time_prekeys, {})

    #####################################################################################
    # WHAT AN ATTACKER MIGHT CHANGE: ALICE REFUSES, AND SENDS NOTHING
    def assert_alice_refuses(self, bundle: dict) -> None:
        with self.assertRaises(SessionError):
            self.alice.alice_x3dh(bundle)
        self.assertEqual(self.alice.sent, [])
        self.assertFalse(self.alice.use_double_ratchet)

    def test_prekeys_signed_by_someone_else(self):
        self.assert_alice_refuses(self.bob_answers(signing_key=EC.generate_key_pair().private))

    def test_a_swapped_elliptic_curve_prekey(self):
        bundle = self.bob_answers()
        bundle['OPK'] = EC.encode_point(EC.generate_key_pair().public)
        self.assert_alice_refuses(bundle)

    def test_a_swapped_kem_prekey(self):
        bundle = self.bob_answers()
        bundle['PQPK'], _ = KEM.keygen()
        self.assert_alice_refuses(bundle)

    def test_prekeys_made_for_someone_else(self):
        # Real keys and a real signature from Bob, but made for Carol: the server passes them to Alice
        self.assert_alice_refuses(self.bob_answers(requester=CAROL_UID))

    #####################################################################################
    # WHAT AN ATTACKER MIGHT CHANGE: BOB REFUSES
    def test_an_unknown_prekey_id(self):
        init = self.alice_starts()
        init['prekey_id'] = kem.key_id(KEM.keygen()[0])
        with self.assertRaises(SessionError):
            self.bob.bob_x3dh(init)
        self.assertFalse(self.bob.use_double_ratchet)

    def test_prekeys_cannot_be_used_twice(self):
        init = self.alice_starts()
        self.bob.bob_x3dh(init)
        with self.assertRaises(SessionError):  # the same X3DHInit again: its keys are gone
            self.bob.bob_x3dh(init)

    def test_someone_else_cannot_use_prekeys_made_for_alice(self):
        # Carol sends Bob an X3DHInit naming the keys he made for Alice. They stay for Alice's chat
        init = self.alice_starts()
        bob_with_carol = make_user(BOB_UID, CAROL_UID, self.bob.IK, self.bob.one_time_prekeys)
        with self.assertRaises(SessionError):
            bob_with_carol.bob_x3dh(init)
        self.assertIn(init['prekey_id'], self.bob.one_time_prekeys)
        self.bob.bob_x3dh(init)
        self.assert_session_works(self.alice, self.bob)

    def test_a_tampered_kem_ciphertext_gives_a_different_secret(self):
        # Neither KEM raises: Bob gets a different secret, so the initial message doesn't decrypt
        for position, scheme in ((0, 'ML-KEM'), (-1, 'HQC')):
            with self.subTest(scheme):
                self.setUp()
                init = self.alice_starts()
                tampered = bytearray(init['KEM_ciphertext'])
                tampered[position] ^= 1
                init['KEM_ciphertext'] = bytes(tampered)
                with self.assertRaises(InvalidTag):
                    self.bob.bob_x3dh(init)


class TestSharedSecret(unittest.TestCase):

    def setUp(self) -> None:
        self.dhs = bytes(range(3 * EC.cpwps))
        self.kem_secret = bytes(range(64))

    def test_length_and_repeatable(self):
        secret = x3dh_shared_secret(EC, KEM, self.dhs, self.kem_secret)
        self.assertEqual(len(secret), 32)
        self.assertEqual(secret, x3dh_shared_secret(EC, KEM, self.dhs, self.kem_secret))

    def test_is_the_pqxdh_kdf(self):
        # SK = HKDF(salt = 64 zero bytes, IKM = F || DH1 || DH2 || DH3 || SS, info), F being P-256's field size
        expected = kdf.hkdf(bytes(64), b'\xff' * 32 + self.dhs + self.kem_secret,
                            b'SecureMessenger_P-256_SHA-512_ML-KEM-512+HQC-1', 32)
        self.assertEqual(x3dh_shared_secret(EC, KEM, self.dhs, self.kem_secret), expected)

    def test_depends_on_every_part(self):
        secret = x3dh_shared_secret(EC, KEM, self.dhs, self.kem_secret)
        for description, dhs, kem_secret in (
                ('a DH output', b'\x01' + self.dhs[1:], self.kem_secret),
                ("ML-KEM's secret", self.dhs, b'\x01' + self.kem_secret[1:]),
                ("HQC's secret", self.dhs, self.kem_secret[:-1] + b'\x01')):
            with self.subTest(description):
                self.assertNotEqual(x3dh_shared_secret(EC, KEM, dhs, kem_secret), secret)


if __name__ == '__main__':
    unittest.main()
