'''Tests for the server's part in starting a chat: passing Alice's request for prekeys on to Bob
(EstablishConnection -> PrekeyRequest), and Bob's answer back to Alice (SharePrekeys -> PrekeyBundle).
No sockets: each user's send_data is replaced by a list of what they were sent.
Run from the project root: ./venv/bin/python -m unittest tests.test_server_prekeys'''

# Python Imports
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

# Local Imports
from backend.server import PREKEY_REQUEST_INTERVAL, ServerSocket
from connections import make_one_time_prekeys
from crypto.ec.elliptic_curves import EllipticCurve
from protocol import Protocol, ProtocolError

EC = EllipticCurve('P-256')
ALICE, BOB, CAROL = 'apple-river-stone', 'cherry-window-violin', 'cherry-window-stone'


class FakeServer:
    '''The parts of backend.server.Server these commands use.'''

    def __init__(self) -> None:
        self.curve_name = EC.name
        self.online: dict[str, ServerSocket] = {}


class TestServerPrekeys(unittest.TestCase):

    def setUp(self) -> None:
        self.server = FakeServer()
        self.users: dict[str, ServerSocket] = {}
        self.identity_keys = {}
        self.sent: dict[str, list[bytes]] = {}
        for uid in (ALICE, BOB, CAROL):
            self.log_in(uid)
        self.alice, self.bob = self.users[ALICE], self.users[BOB]
        quiet = redirect_stdout(io.StringIO())  # the server's log
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def log_in(self, uid: str) -> None:
        user = ServerSocket(None, '127.0.0.1:50000', self.server)  # type: ignore[arg-type]
        self.identity_keys[uid] = EC.generate_key_pair()
        user.uid, user.ec, user.shared_key = uid, EC, b'logged in'
        user.comp_public_IK = EC.encode_point(self.identity_keys[uid].public)
        self.sent[uid] = []
        user.send_data = self.sent[uid].append  # type: ignore[method-assign]
        self.users[uid] = self.server.online[uid] = user

    def share_prekeys(self, requester: str, signer: str = BOB, signed_for: str | None = None) -> dict:
        '''Bob's SharePrekeys for requester, as his client makes it (signed by signer, for signed_for).'''
        keys, signature = make_one_time_prekeys(EC, self.identity_keys[signer], signed_for or requester)
        return {'peer_uid': requester, 'OPK': EC.encode_point(keys.OPK.public), 'PQPK': keys.PQPK[0],
                'signature': signature}

    # EstablishConnection
    def test_a_request_is_passed_on_to_bob(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        self.assertEqual([Protocol.decode(data, EC) for data in self.sent[BOB]],
                         [{'cmd': 'PrekeyRequest', 'peer_uid': ALICE}])
        self.assertIn(ALICE, self.bob.prekey_requests)

    def test_it_goes_through_the_dispatcher(self):
        self.alice.handle_server_data(Protocol.encode('EstablishConnection', peer_uid=BOB))
        self.assertEqual(len(self.sent[BOB]), 1)

    def test_nothing_is_sent_for_someone_offline(self):
        del self.server.online[BOB]
        self.alice.establish_connection_command({'peer_uid': BOB})
        self.assertEqual(self.sent[BOB], [])
        self.assertEqual(self.bob.prekey_requests, {})

    def test_nothing_is_sent_for_a_request_to_yourself(self):
        self.alice.establish_connection_command({'peer_uid': ALICE})
        self.assertEqual(self.sent[ALICE], [])
        self.assertEqual(self.alice.prekey_requests, {})

    def test_asking_again_too_soon_is_ignored(self):
        with mock.patch('backend.server.time.monotonic', return_value=1000.0):
            self.alice.establish_connection_command({'peer_uid': BOB})
        with mock.patch('backend.server.time.monotonic', return_value=1000.0 + PREKEY_REQUEST_INTERVAL - 0.1):
            self.alice.establish_connection_command({'peer_uid': BOB})
        self.assertEqual(len(self.sent[BOB]), 1)
        with mock.patch('backend.server.time.monotonic', return_value=1000.0 + PREKEY_REQUEST_INTERVAL):
            self.alice.establish_connection_command({'peer_uid': BOB})
        self.assertEqual(len(self.sent[BOB]), 2)

    def test_the_limit_is_per_user(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        self.users[CAROL].establish_connection_command({'peer_uid': BOB})
        self.assertEqual(len(self.sent[BOB]), 2)

    def test_asking_again_once_answered_is_allowed(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        self.bob.share_prekeys_command(self.share_prekeys(ALICE))
        self.alice.establish_connection_command({'peer_uid': BOB})
        self.assertEqual(len(self.sent[BOB]), 2)

    # SharePrekeys
    def test_an_answer_reaches_alice_with_bobs_identity_key(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        answer = self.share_prekeys(ALICE)
        self.bob.share_prekeys_command(answer)

        self.assertEqual(len(self.sent[ALICE]), 1)
        bundle = Protocol.decode(self.sent[ALICE][0], EC, 'PrekeyBundle')
        self.assertEqual(bundle, {'cmd': 'PrekeyBundle', 'peer_uid': BOB, 'IPK': self.bob.comp_public_IK, **{
            key: answer[key] for key in ('OPK', 'PQPK', 'signature')}})
        self.assertEqual(self.bob.prekey_requests, {})

    def test_prekeys_nobody_asked_for_are_not_passed_on(self):
        self.bob.share_prekeys_command(self.share_prekeys(ALICE))
        self.assertEqual(self.sent[ALICE], [])

    def test_a_second_answer_to_one_request_is_not_passed_on(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        self.bob.share_prekeys_command(self.share_prekeys(ALICE))
        self.bob.share_prekeys_command(self.share_prekeys(ALICE))  # ignored, not refused: see share_prekeys_command
        self.assertEqual(len(self.sent[ALICE]), 1)

    def test_prekeys_signed_by_someone_else_are_refused(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        with self.assertRaisesRegex(ProtocolError, 'not signed'):
            self.bob.share_prekeys_command(self.share_prekeys(ALICE, signer=CAROL))
        self.assertEqual(self.sent[ALICE], [])

    def test_prekeys_made_for_someone_else_are_refused(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        with self.assertRaisesRegex(ProtocolError, 'not signed'):
            self.bob.share_prekeys_command(self.share_prekeys(ALICE, signed_for=CAROL))
        self.assertEqual(self.sent[ALICE], [])

    def test_nothing_is_sent_if_alice_went_offline(self):
        self.alice.establish_connection_command({'peer_uid': BOB})
        del self.server.online[ALICE]
        self.bob.share_prekeys_command(self.share_prekeys(ALICE))
        self.assertEqual(self.sent[ALICE], [])
        self.assertEqual(self.bob.prekey_requests, {})


if __name__ == '__main__':
    unittest.main()
