'''Tests for setting up a session: what happens when both users open the chat at the same moment,
and that a message the double ratchet can't decrypt doesn't break the session.
No server is needed. Run from the project root: ./venv/bin/python -m unittest tests.test_session'''

# Python Imports
import unittest
from unittest import mock

# Local Imports
from client import SERVER_UID, Client
from connections import Connection, Peer
from crypto.elliptic_curves import EllipticCurve
from crypto.signal_protocol import DoubleRatchet
from protocol import Protocol
from receiver import Receiver

EC = EllipticCurve('P-256')
LOW_UID, HIGH_UID = 'a' * 16, 'b' * 16


def prekey_bundle(peer_uid: str) -> bytes:
    keys = EC.generate_key_pair()
    return Protocol.encode('PrekeyBundle', peer_uid=peer_uid, IPK=EC.encode_point(keys.public),
                           SPK=EC.encode_point(keys.public), signature=EC.sign(b'spk', keys.private))


def x3dh_init() -> bytes:
    return Protocol.encode('X3DHInit', IPKa=EC.generate_key_pair().public, EPKa=EC.generate_key_pair().public,
                           ciphertext=b'initial message')


class TestRatchetRollback(unittest.TestCase):

    def test_a_message_from_another_session_does_not_break_this_one(self):
        bob_keys = EC.generate_key_pair()
        alice = DoubleRatchet(EC, bytes(32), bob_keys.public)
        bob = DoubleRatchet(EC, bytes(32), bob_keys)
        stranger = DoubleRatchet(EC, bytes(range(32)), bob_keys.public)  # a different session

        self.assertEqual(bob.ratchet_decrypt(alice.ratchet_encrypt(b'one')), b'one')
        with self.assertRaises(Exception):  # noqa: B017 - AES raises a bare Exception
            bob.ratchet_decrypt(stranger.ratchet_encrypt(b'not for this session'))
        # Without the rollback, the stranger's new ratchet key would have moved bob's ratchet on
        self.assertEqual(bob.ratchet_decrypt(alice.ratchet_encrypt(b'two')), b'two')
        self.assertEqual(alice.ratchet_decrypt(bob.ratchet_encrypt(b'reply')), b'reply')

    def test_a_tampered_message_does_not_use_up_its_key(self):
        bob_keys = EC.generate_key_pair()
        alice = DoubleRatchet(EC, bytes(32), bob_keys.public)
        bob = DoubleRatchet(EC, bytes(32), bob_keys)
        message = alice.ratchet_encrypt(b'hello')
        tampered = message[:-1] + bytes([message[-1] ^ 1])
        with self.assertRaises(Exception):  # noqa: B017
            bob.ratchet_decrypt(tampered)
        self.assertEqual(bob.ratchet_decrypt(message), b'hello')


def make_connection(uid: str, peer_uid: str) -> Connection:
    '''A Connection with what the X3DH logic needs. alice_x3dh and bob_x3dh are replaced by the tests.'''
    connection = Connection.__new__(Connection)
    connection.uid = uid
    connection.peer = Peer(peer_uid, 'Peer')
    connection.ec = EC
    connection.receiver = Receiver(None, [])  # never started: tests queue messages themselves
    connection.running = True
    connection.is_initiator = True  # the case being tested: this user asked for a prekey bundle
    connection.peer_also_initiated = False
    connection.to_resend = None
    connection.to_resend_size = 0
    connection.ratchet_lock = mock.MagicMock()
    connection.receiver.msg_queue[peer_uid] = []
    connection.receiver.msg_queue[SERVER_UID] = []
    return connection


class TestSimultaneousOpen(unittest.TestCase):

    def setUp(self) -> None:
        self.calls: list[str] = []

    def patch_roles(self, connection: Connection) -> None:
        connection.alice_x3dh = lambda bundle: self.calls.append('alice')
        connection.bob_x3dh = lambda init: self.calls.append('bob')

    def test_lower_id_stays_alice_during_the_handshake(self):
        connection = make_connection(LOW_UID, HIGH_UID)
        self.patch_roles(connection)
        connection.receiver.msg_queue[HIGH_UID].append(x3dh_init())

        self.assertFalse(connection.try_x3dh_messages())  # drops their X3DHInit and keeps waiting
        self.assertEqual(connection.receiver.msg_queue[HIGH_UID], [])
        self.assertTrue(connection.peer_also_initiated)

        connection.receiver.msg_queue[SERVER_UID].append(prekey_bundle(HIGH_UID))
        self.assertTrue(connection.try_x3dh_messages())
        self.assertEqual(self.calls, ['alice'])
        self.assertTrue(connection.is_initiator)

    def test_higher_id_switches_to_bob_during_the_handshake(self):
        connection = make_connection(HIGH_UID, LOW_UID)
        self.patch_roles(connection)
        connection.receiver.msg_queue[SERVER_UID].append(prekey_bundle(LOW_UID))  # its own bundle arrived too
        connection.receiver.msg_queue[LOW_UID].append(x3dh_init())

        self.assertTrue(connection.try_x3dh_messages())
        self.assertEqual(self.calls, ['bob'])
        self.assertFalse(connection.is_initiator)

    def test_higher_id_switches_after_its_session_started_and_resends(self):
        connection = make_connection(HIGH_UID, LOW_UID)
        connection.bob_x3dh = lambda init: self.calls.append('bob')
        connection._send_data = lambda data, sender: self.calls.append(data)
        connection.to_resend = [b'sent too early', b'also too early']

        connection.handle_late_x3dh_init({'cmd': 'X3DHInit'})
        self.assertEqual(self.calls, ['bob', b'sent too early', b'also too early'])  # resent in the new session
        self.assertFalse(connection.is_initiator)
        self.assertIsNone(connection.to_resend)

    def test_lower_id_ignores_a_late_x3dh_init(self):
        connection = make_connection(LOW_UID, HIGH_UID)
        connection.bob_x3dh = lambda init: self.calls.append('bob')
        connection.handle_late_x3dh_init({'cmd': 'X3DHInit'})
        self.assertEqual(self.calls, [])
        self.assertTrue(connection.peer_also_initiated)  # their old session's messages are skipped quietly

    def test_big_messages_are_not_kept_for_resending(self):
        connection = make_connection(HIGH_UID, LOW_UID)
        connection.to_resend = []
        connection.keep_in_case_of_resend(b'small')
        self.assertEqual(connection.to_resend, [b'small'])
        connection.keep_in_case_of_resend(bytes(11 * 1024 * 1024))
        self.assertIsNone(connection.to_resend)

    def test_a_prekey_bundle_for_a_different_chat_is_ignored(self):
        connection = make_connection(LOW_UID, HIGH_UID)
        self.patch_roles(connection)
        connection.receiver.msg_queue[SERVER_UID].append(prekey_bundle('c' * 16))
        self.assertFalse(connection.try_x3dh_messages())
        connection.remove_prekey_bundles()  # only removes this chat's bundles
        self.assertEqual(len(connection.receiver.msg_queue[SERVER_UID]), 1)


class TestServerReplies(unittest.TestCase):

    def test_replies_skip_prekey_bundles(self):
        client = Client('127.0.0.1', 6174, 'P-256')
        client.receiver = Receiver(None, [])
        client.msg_queue = client.receiver.msg_queue
        bundle = prekey_bundle(HIGH_UID)
        client.msg_queue[SERVER_UID] = [bundle, b'online']
        self.assertEqual(client.get_data_from_server(timeout=1), b'online')
        self.assertEqual(client.msg_queue[SERVER_UID], [bundle])  # left for the connection that asked for it


if __name__ == '__main__':
    unittest.main()
