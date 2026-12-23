'''Tests for setting up a session: what happens when both users open the chat at the same moment,
and that a message the double ratchet can't decrypt doesn't break the session.
No real server is needed. Run from the project root: ./venv/bin/python -m unittest tests.test_session'''

# Python Imports
import socket
import threading
import unittest
from unittest import mock

# Local Imports
from client import SERVER_UID, Client, ClientError
from connections import Connection, Peer, SessionError
from crypto import kem
from crypto.aes.aes import InvalidTag, aes_decrypt
from crypto.ec.elliptic_curves import EllipticCurve
from crypto.server_words import server_words
from crypto.signal_protocol import DoubleRatchet
from protocol import Protocol, ProtocolError
from receiver import Receiver

EC = EllipticCurve('P-256')
LOW_UID, HIGH_UID = 'apple-river-stone', 'cherry-window-violin'  # LOW_UID < HIGH_UID
KEM = kem.for_curve('P-256')
KEM_EK, _ = KEM.keygen()  # the X3DH logic tests only need the messages to decode
AD = bytes(range(2 * EC.cpwps))  # Encode(IK_A) || Encode(IK_B): any fixed bytes will do for the ratchet tests


def prekey_bundle(peer_uid: str) -> bytes:
    keys = EC.generate_key_pair()
    return Protocol.encode('PrekeyBundle', peer_uid=peer_uid, IPK=EC.encode_point(keys.public),
                           OPK=EC.encode_point(keys.public), PQPK=KEM_EK, signature=EC.sign(b'prekeys', keys.private))


def x3dh_init() -> bytes:
    return Protocol.encode('X3DHInit', IPKa=EC.generate_key_pair().public, EPKa=EC.generate_key_pair().public,
                           ciphertext=b'initial message', prekey_id=kem.key_id(KEM_EK),
                           KEM_ciphertext=bytes(KEM.ciphertext_size))


class TestRatchetRollback(unittest.TestCase):

    def test_a_message_from_another_session_does_not_break_this_one(self):
        bob_keys = EC.generate_key_pair()
        alice = DoubleRatchet(EC, bytes(32), AD, received_dh_key=bob_keys.public)
        bob = DoubleRatchet(EC, bytes(32), AD, sending_dh_key_pair=bob_keys)
        stranger = DoubleRatchet(EC, bytes(range(32)), AD, received_dh_key=bob_keys.public)  # a different session

        self.assertEqual(bob.ratchet_decrypt(alice.ratchet_encrypt(b'one')), b'one')
        with self.assertRaises(InvalidTag):
            bob.ratchet_decrypt(stranger.ratchet_encrypt(b'not for this session'))
        # Without the rollback, the stranger's new ratchet key would have moved bob's ratchet on
        self.assertEqual(bob.ratchet_decrypt(alice.ratchet_encrypt(b'two')), b'two')
        self.assertEqual(alice.ratchet_decrypt(bob.ratchet_encrypt(b'reply')), b'reply')

    def test_a_tampered_message_does_not_use_up_its_key(self):
        bob_keys = EC.generate_key_pair()
        alice = DoubleRatchet(EC, bytes(32), AD, received_dh_key=bob_keys.public)
        bob = DoubleRatchet(EC, bytes(32), AD, sending_dh_key_pair=bob_keys)
        message = alice.ratchet_encrypt(b'hello')
        tampered = message[:-1] + bytes([message[-1] ^ 1])
        with self.assertRaises(InvalidTag):
            bob.ratchet_decrypt(tampered)
        self.assertEqual(bob.ratchet_decrypt(message), b'hello')


class TestAssociatedData(unittest.TestCase):
    '''ENCRYPT(mk, plaintext, AD || header): AD and the header are authenticated with every message.'''

    def setUp(self) -> None:
        self.bob_keys = EC.generate_key_pair()
        self.alice = DoubleRatchet(EC, bytes(32), AD, received_dh_key=self.bob_keys.public)

    def test_a_different_ad_cannot_decrypt(self):
        # Same shared secret, different identities: e.g. a session someone else's keys were swapped into
        other_ad = AD[:-1] + bytes([AD[-1] ^ 1])
        bob = DoubleRatchet(EC, bytes(32), other_ad, sending_dh_key_pair=self.bob_keys)
        with self.assertRaises(InvalidTag):
            bob.ratchet_decrypt(self.alice.ratchet_encrypt(b'hello'))

    def test_a_tampered_header_cannot_decrypt(self):
        # The previous chain length isn't used to make the first message's key, so before the header was
        # authenticated, changing it went unnoticed
        bob = DoubleRatchet(EC, bytes(32), AD, sending_dh_key_pair=self.bob_keys)
        message = self.alice.ratchet_encrypt(b'hello')
        tampered = message[:EC.cpwps] + (1).to_bytes(2, 'big') + message[EC.cpwps + 2:]
        with self.assertRaises(InvalidTag):
            bob.ratchet_decrypt(tampered)
        self.assertEqual(bob.ratchet_decrypt(message), b'hello')

    def test_skipped_messages_are_checked_too(self):
        bob = DoubleRatchet(EC, bytes(32), AD, sending_dh_key_pair=self.bob_keys)
        first, second = self.alice.ratchet_encrypt(b'first'), self.alice.ratchet_encrypt(b'second')
        self.assertEqual(bob.ratchet_decrypt(second), b'second')  # first's key is kept as skipped
        tampered = first[:EC.cpwps] + (1).to_bytes(2, 'big') + first[EC.cpwps + 2:]  # same key, other header
        with self.assertRaises(InvalidTag):
            bob.ratchet_decrypt(tampered)
        self.assertEqual(bob.ratchet_decrypt(first), b'first')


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
        connection.receiver.msg_queue[SERVER_UID].append(prekey_bundle('garden-castle-ocean'))
        self.assertFalse(connection.try_x3dh_messages())
        connection.remove_prekey_bundles()  # only removes this chat's bundles
        self.assertEqual(len(connection.receiver.msg_queue[SERVER_UID]), 1)


class TestPrekeyBundleSignature(unittest.TestCase):

    def test_a_badly_signed_prekey_bundle_is_refused(self):
        connection = make_connection(LOW_UID, HIGH_UID)
        connection.EKa = EC.generate_key_pair()
        bundle = Protocol.decode(prekey_bundle(HIGH_UID), EC)  # signed over the wrong data
        with self.assertRaisesRegex(SessionError, "aren't signed properly"):
            Connection.alice_x3dh(connection, bundle)


class TestServerHandshake(unittest.TestCase):
    '''The client's side of the ECDHE_ECDSA handshake, against a scripted ServerCurve and ServerHello.'''

    @classmethod
    def setUpClass(cls) -> None:
        # The real server's identity keys, one per curve. The server chooses P-256
        cls.identity = {name: EllipticCurve(name).generate_key_pair() for name in Protocol.SUPPORTED_CURVES}
        cls.public_keys = {name: EllipticCurve(name).encode_point(keys.public) for name, keys in cls.identity.items()}

    def setUp(self) -> None:
        self.server_keys = self.identity['P-256']
        self.document = bytes(32)

    def server_hello(self, client_ephemeral: tuple[int, int], server_ephemeral: tuple[int, int],
                     signing_key: int | None = None) -> bytes:
        '''A ServerHello with the real server's public keys, signed by the real server unless signing_key is given.'''
        signed = Protocol.server_hello_signed_data(EC, self.document, client_ephemeral, server_ephemeral)
        return Protocol.encode('ServerHello', server_keys=self.public_keys, public_EKs=server_ephemeral,
                               document=self.document,
                               signature=EC.sign(signed, signing_key or self.server_keys.private))

    def handshake(self, make_reply, curve: str = 'P-256') -> Client:
        '''Runs the client's handshake with a server that chooses curve. make_reply gets the client's
        ephemeral public key and returns the ServerHello.'''
        client = Client('127.0.0.1', 6174)
        sent: list[bytes] = []
        client.send_data_to_server = sent.append
        replies = iter([lambda: Protocol.encode('ServerCurve', curve_name=curve),
                        lambda: make_reply(Protocol.decode(sent[0], EC)['client_ephemeral_public'])])
        client.get_data_from_server = lambda: next(replies)()
        client.initial_ecdhe_ecdsa()
        return client

    def test_the_client_uses_the_servers_curve(self):
        server_ephemeral = EC.generate_key_pair().public
        client = self.handshake(lambda client_ephemeral: self.server_hello(client_ephemeral, server_ephemeral))
        self.assertEqual((client.curve_name, client.ec.name), ('P-256', 'P-256'))

    def test_a_changed_curve_is_caught(self):
        # A man in the middle changes ServerCurve to P-384. The client's handshake is then on P-384, and
        # the real server's reply, made on P-256, isn't valid on P-384
        with self.assertRaises(ProtocolError):
            self.handshake(lambda client_ephemeral: self.server_hello(EC.generate_key_pair().public,
                                                                      EC.generate_key_pair().public), curve='P-384')

    def test_the_first_message_must_be_the_curve(self):
        client = Client('127.0.0.1', 6174)
        client.send_data_to_server = lambda data: None
        client.get_data_from_server = lambda: Protocol.encode('RegisterUID')
        with self.assertRaises(ProtocolError):  # connect() turns it into a ClientError
            client.initial_ecdhe_ecdsa()

    def test_a_genuine_server_hello_is_accepted(self):
        server_ephemeral = EC.generate_key_pair().public
        client = self.handshake(lambda client_ephemeral: self.server_hello(client_ephemeral, server_ephemeral))
        self.assertEqual(len(client.shared_key), 32)
        self.assertEqual(client.server_words, server_words(self.public_keys))  # worked out, not sent

    def test_copying_the_real_keys_without_the_private_key_fails(self):
        # An impersonator can send the real server's public keys, so the words would match, but can
        # only sign with a key of their own
        impersonator = EC.generate_key_pair()
        with self.assertRaisesRegex(ClientError, 'signature is invalid'):
            self.handshake(lambda client_ephemeral: self.server_hello(client_ephemeral, EC.generate_key_pair().public,
                                                                      signing_key=impersonator.private))

    def test_a_recorded_server_hello_cannot_be_replayed(self):
        recorded = self.server_hello(EC.generate_key_pair().public, EC.generate_key_pair().public)  # another client's
        with self.assertRaisesRegex(ClientError, 'signature is invalid'):
            self.handshake(lambda client_ephemeral: recorded)

    def test_the_server_ephemeral_key_cannot_be_swapped(self):
        def swapped(client_ephemeral):  # a real signature, with a man in the middle's ephemeral key put in its place
            hello = Protocol.decode(self.server_hello(client_ephemeral, EC.generate_key_pair().public), EC)
            return Protocol.encode('ServerHello', server_keys=hello['server_keys'], public_EKs=EC.generate_key_pair().public,
                                   document=hello['document'], signature=hello['signature'])
        with self.assertRaisesRegex(ClientError, 'signature is invalid'):
            self.handshake(swapped)

    def test_signed_data_depends_on_every_part(self):
        keys = [EC.generate_key_pair().public for _ in range(3)]
        base = Protocol.server_hello_signed_data(EC, self.document, keys[0], keys[1])
        self.assertNotEqual(base, Protocol.server_hello_signed_data(EC, bytes([1]) + self.document[1:], keys[0], keys[1]))
        self.assertNotEqual(base, Protocol.server_hello_signed_data(EC, self.document, keys[2], keys[1]))
        self.assertNotEqual(base, Protocol.server_hello_signed_data(EC, self.document, keys[0], keys[2]))
        self.assertNotEqual(base, Protocol.server_hello_signed_data(EC, self.document, keys[1], keys[0]))  # order matters
        self.assertNotEqual(base, Protocol.server_hello_signed_data(EllipticCurve('P-384'), self.document,
                                                                    EllipticCurve('P-384').generate_key_pair().public,
                                                                    EllipticCurve('P-384').generate_key_pair().public))


class TestServerReplies(unittest.TestCase):

    def test_replies_skip_prekey_bundles(self):
        client = Client('127.0.0.1', 6174)
        client.receiver = Receiver(None, [])
        client.msg_queue = client.receiver.msg_queue
        bundle = prekey_bundle(HIGH_UID)
        client.msg_queue[SERVER_UID] = [bundle, b'online']
        self.assertEqual(client.get_data_from_server(timeout=1), b'online')
        self.assertEqual(client.msg_queue[SERVER_UID], [bundle])  # left for the connection that asked for it


class TestReconnecting(unittest.TestCase):
    '''Connecting again after leaving a server (e.g. after not accepting its words), against a small
    scripted server that, like the real one, drops a client whose first message isn't a plain InitDiffieHellman.'''

    def setUp(self) -> None:
        self.identity = {name: EllipticCurve(name).generate_key_pair() for name in Protocol.SUPPORTED_CURVES}
        self.public_keys = {name: EllipticCurve(name).encode_point(keys.public) for name, keys in self.identity.items()}
        self.listener = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(self.listener.close)
        self.port: int = self.listener.getsockname()[1]
        self.first_messages_ok: list[bool] = []
        self.drop_everyone = False
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:  # closed by the test
                return
            with sock:
                curve = Protocol.pack_envelope(SERVER_UID, Protocol.encode('ServerCurve', curve_name='P-256'))
                sock.sendall(len(curve).to_bytes(4, 'big') + curve)
                frame = self.receive_frame(sock)
                try:
                    _, data = Protocol.unpack_envelope(frame)
                    client_ephemeral = Protocol.decode(data, EC, expected='InitDiffieHellman')['client_ephemeral_public']
                except Exception:  # noqa: BLE001 - anything unreadable: drop the client, as the real server does
                    self.first_messages_ok.append(False)
                    continue
                self.first_messages_ok.append(True)
                if self.drop_everyone:
                    continue
                server_ephemeral = EC.generate_key_pair().public
                document = bytes(32)
                signed = Protocol.server_hello_signed_data(EC, document, client_ephemeral, server_ephemeral)
                hello = Protocol.encode('ServerHello', server_keys=self.public_keys, public_EKs=server_ephemeral,
                                        document=document, signature=EC.sign(signed, self.identity['P-256'].private))
                envelope = Protocol.pack_envelope(SERVER_UID, hello)
                sock.sendall(len(envelope).to_bytes(4, 'big') + envelope)
                while sock.recv(4096):  # until the client hangs up
                    pass

    @staticmethod
    def receive_frame(sock: socket.socket) -> bytes:
        size = int.from_bytes(sock.recv(4, socket.MSG_WAITALL), 'big')
        return sock.recv(size, socket.MSG_WAITALL)

    def test_leaving_then_connecting_again(self):
        client = Client('127.0.0.1', self.port)
        client.connect()
        words = client.server_words
        client.disconnect()  # what leaving after seeing the words does
        self.assertEqual((client.shared_key, client.server_words), (b'', []))
        client.connect()  # used to send its first message encrypted with the old key, and be dropped
        self.assertEqual(client.server_words, words)
        self.assertEqual(self.first_messages_ok, [True, True])
        client.close()

    def test_being_dropped_during_the_handshake_is_an_error_not_a_lost_connection(self):
        self.drop_everyone = True
        lost: list[bool] = []
        client = Client('127.0.0.1', self.port)
        with self.assertRaises(ClientError):
            client.connect(on_disconnect=lambda: lost.append(True))
        self.assertEqual(lost, [])  # the app closes itself when told the connection was lost


if __name__ == '__main__':
    unittest.main()


class TestSendLock(unittest.TestCase):
    '''The client, its prekey thread and every connection write to the same socket from their own threads.
    Each message has to reach the socket whole: an interleaved one corrupts it and everything after it.'''

    SENDERS, MESSAGES_EACH, SIZE = 4, 5, 256 * 1024  # big enough that sendall takes more than one write

    def test_messages_sent_at_once_arrive_whole(self):
        sock, server_end = socket.socketpair()
        self.addCleanup(sock.close)
        self.addCleanup(server_end.close)

        client = Client('127.0.0.1', 6174)
        client.sock, client.shared_key, client.ec, client.IK = sock, bytes(32), EC, EC.generate_key_pair()
        client.uid, client.receiver = LOW_UID, Receiver(None, [])
        connections = [client.open_connection(Peer(uid, uid), lambda *_: None)
                       for uid in (HIGH_UID, 'cherry-window-stone', 'apple-river-violin')]
        senders = [lambda data: client.send_data_to_server(data)] + [c.send_data for c in connections]

        received: list[bytes] = []
        reader = threading.Thread(target=self.read_frames, daemon=True,
                                  args=(server_end, self.SENDERS * self.MESSAGES_EACH, received))
        reader.start()
        threads = [threading.Thread(target=lambda send=send, n=n: [send(bytes([n]) * self.SIZE)
                                                                   for _ in range(self.MESSAGES_EACH)])
                   for n, send in enumerate(senders)]
        for thread in threads:
            thread.start()
        reader.join(10)  # done once every message is read, or the stream is corrupted
        for thread in threads:
            thread.join(1)  # if it was corrupted, a sender may be stuck: the assert says so

        # Each message is one sender's number, repeated: count the ones that arrived whole
        whole = [message[0] for message in received if message == bytes([message[0]]) * self.SIZE]
        self.assertEqual(sorted(whole), [n for n in range(self.SENDERS) for _ in range(self.MESSAGES_EACH)])

    @staticmethod
    def read_frames(sock: socket.socket, count: int, received: list[bytes]) -> None:
        def read_exactly(length: int) -> bytes:
            data = b''
            while len(data) < length:
                if not (chunk := sock.recv(length - len(data))):
                    raise ConnectionError
                data += chunk
            return data

        try:
            for _ in range(count):
                frame = read_exactly(int.from_bytes(read_exactly(4), 'big'))
                received.append(Protocol.unpack_envelope(aes_decrypt(frame, bytes(32)))[1])
        except Exception:  # noqa: BLE001 - a corrupted stream: the test sees the missing messages
            sock.shutdown(socket.SHUT_RDWR)  # so the senders aren't left waiting for it to read


class TestPrekeyRequests(unittest.TestCase):
    '''A PrekeyRequest from the server goes to the client's on_prekey_request, not into the queue.'''

    def setUp(self) -> None:
        self.receiver = Receiver(None, [])
        self.requests: list[bytes] = []
        self.receiver.on_prekey_request = self.requests.append
        self.request = Protocol.encode('PrekeyRequest', peer_uid=HIGH_UID)

    def test_a_request_from_the_server_is_handed_over(self):
        self.assertTrue(self.receiver.handle_recieved_data(self.request, SERVER_UID))
        self.assertEqual(self.requests, [self.request])
        self.assertEqual(self.receiver.msg_queue, {})
        self.assertEqual(self.receiver.messages_received, 0)

    def test_a_request_with_nothing_to_hand_it_to_is_dropped(self):
        self.receiver.on_prekey_request = None
        self.assertTrue(self.receiver.handle_recieved_data(self.request, SERVER_UID))
        self.assertEqual(self.receiver.msg_queue, {})

    def test_a_request_from_another_user_is_not_handed_over(self):
        # Only the server may ask: a user's message looking like one is queued like any other
        self.receiver.handle_recieved_data(self.request, HIGH_UID)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.receiver.msg_queue, {HIGH_UID: [self.request]})

    def test_other_messages_from_the_server_are_queued(self):
        bundle = prekey_bundle(HIGH_UID)
        self.receiver.handle_recieved_data(bundle, SERVER_UID)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.receiver.msg_queue, {SERVER_UID: [bundle]})

    def test_the_client_answers_with_prekeys(self):
        client = Client('127.0.0.1', 6174)
        client.ec, client.IK, client.receiver = EC, EC.generate_key_pair(), self.receiver
        answered = threading.Event()
        sent: list[bytes] = []
        client.send_data_to_server = lambda data: (sent.append(data), answered.set())  # type: ignore[method-assign]
        self.receiver.on_prekey_request = client.answer_prekey_request

        self.receiver.handle_recieved_data(self.request, SERVER_UID)
        self.assertTrue(answered.wait(5))
        answer = Protocol.decode(sent[0], EC, 'SharePrekeys')
        self.assertEqual(answer['peer_uid'], HIGH_UID)
        self.assertEqual(len(client.one_time_prekeys), 1)
