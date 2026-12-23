'''Tests for the server's message log: summaries of each message (Protocol.describe) and lining the
columns up. Run from the project root: ./venv/bin/python -m unittest tests.test_server_log'''

# Python Imports
import io
import json
import re
import unittest
from contextlib import redirect_stdout
from secrets import token_bytes
from unittest import mock

# Local Imports
from backend import server
from backend.server import FROM_ARROW, TO_ARROW, format_address
from crypto.ec.elliptic_curves import EllipticCurve
from protocol import Protocol

EC = EllipticCurve('P-256')
KEYS = EC.generate_key_pair()
ESCAPE_CODE = re.compile(r'\x1b\[[0-9;]*m')


class TestDescribe(unittest.TestCase):

    def test_known_commands_read_like_a_repr(self):
        self.assertEqual(Protocol.describe(Protocol.encode('LoginUID', uid='spot-zero-window')),
                         'LoginUID(uid=spot-zero-window)')
        self.assertEqual(Protocol.describe(Protocol.encode('RegisterUID')), 'RegisterUID()')
        self.assertEqual(Protocol.describe(Protocol.encode('SharePrekeys', peer_uid='spot-zero-window',
                                                           OPK=EC.encode_point(KEYS.public), PQPK=bytes(100),
                                                           signature=EC.sign(b'prekeys', KEYS.private))),
                         'SharePrekeys(peer_uid=spot-zero-window, OPK=<key>, PQPK=<key>, signature=<signature>)')
        self.assertEqual(Protocol.describe(Protocol.encode('X3DHInit', IPKa=KEYS.public, EPKa=KEYS.public, ciphertext=bytes(40),
                                                           prekey_id=bytes(32), KEM_ciphertext=bytes(5201))),
                         'X3DHInit(IPKa=<key>, EPKa=<key>, ciphertext=<40 bytes>, prekey_id=<32 bytes>, '
                         'KEM_ciphertext=<5,201 bytes>)')

    def test_every_command_has_a_summary(self):
        for cmd, schema in Protocol.SCHEMAS.items():
            with self.subTest(cmd=cmd):
                raw: bytes = json.dumps({'cmd': cmd, **dict.fromkeys(schema, 'x')}).encode()  # fields need not be valid
                self.assertTrue(Protocol.describe(raw).startswith(f'{cmd}('))

    def test_secrets_are_never_shown(self):
        password = 'correct horse battery staple'
        self.assertEqual(Protocol.describe(Protocol.encode('LoginPassword', password=password)),
                         'LoginPassword(password=<hidden>)')
        hashed = token_bytes(64)
        described = Protocol.describe(Protocol.encode('RegisterPassword', salt=bytes(16), hashed_password=hashed,
                                                      public_IKs={'P-256': EC.encode_point(KEYS.public)}))
        self.assertIn('hashed_password=<hidden>', described)

    def test_other_messages(self):
        self.assertEqual(Protocol.describe(b'Login Successful'), '"Login Successful"')
        self.assertEqual(Protocol.describe(bytes(range(256)) * 4), '<1,024 bytes>')  # e.g. a relayed encrypted message
        self.assertEqual(Protocol.describe(b''), '<0 bytes>')
        self.assertEqual(Protocol.describe(b'{"cmd": "NoSuchCommand"}'), '"{"cmd": "NoSuchCommand"}"')

    def test_nothing_from_a_client_can_mess_up_the_terminal(self):
        # A client can send anything. Escape codes could recolour or rewrite the server's terminal
        self.assertEqual(Protocol.describe(b'{"cmd": "LoginUID", "uid": "\\u001b[2Jabc"}'), 'LoginUID(uid=<invalid>)')
        self.assertEqual(Protocol.describe(b'\x1b[2J'), '<4 bytes>')
        self.assertEqual(Protocol.describe(b'{"cmd": "LoginUID", "uid": 5}'), 'LoginUID(uid=<invalid>)')


class TestLogLines(unittest.TestCase):

    def setUp(self) -> None:
        patch = mock.patch.object(server, 'log_name_width', server.LOG_MIN_NAME_WIDTH)  # a fresh log for each test
        patch.start()
        self.addCleanup(patch.stop)

    def logged(self, client: str, arrow: str, relayed_to: str = '') -> str:
        output = io.StringIO()
        with redirect_stdout(output):
            server.log_message(client, arrow, b'online', relayed_to)
        return ESCAPE_CODE.sub('', output.getvalue().rstrip('\n'))  # as it looks on screen

    def test_each_kind_of_line(self):
        self.assertEqual(self.logged('spot-zero-window', TO_ARROW), f'spot-zero-window {TO_ARROW} "online"')
        self.assertEqual(self.logged('spot-zero-window', FROM_ARROW), f'spot-zero-window {FROM_ARROW} "online"')
        self.assertEqual(self.logged('spot-zero-window', TO_ARROW, relayed_to='apple-river-stone'),
                         f'spot-zero-window {TO_ARROW} apple-river-stone: "online"')

    def test_addresses_are_bold_and_uids_are_not(self):
        output = io.StringIO()
        with redirect_stdout(output):
            server.log_message(format_address(('127.0.0.1', 64832)), TO_ARROW, b'online')
            server.log_message('spot-zero-window', TO_ARROW, b'online')
        address_line, uid_line = output.getvalue().splitlines()
        self.assertTrue(address_line.startswith('\x1b[1m127.0.0.1:64832\x1b[22m'))
        self.assertNotIn('\x1b', uid_line)

    def test_arrows_line_up_once_the_longest_name_has_been_seen(self):
        names = ['spot-zero-window', 'mushroom-mushroom-mushroom',  # as long as a uid gets
                 format_address(('127.0.0.1', 64832)), format_address(('2001:db8:85a3::8a2e:370:7334', 6174, 0, 0))]
        for name in names:
            self.logged(name, TO_ARROW)
        lines = [self.logged(name, arrow) for name in names for arrow in (TO_ARROW, FROM_ARROW)]
        self.assertEqual(len({line.index(TO_ARROW if TO_ARROW in line else FROM_ARROW) for line in lines}), 1)

    def test_short_names_dont_leave_a_wide_gap(self):
        line = self.logged('cat-dog-sun', TO_ARROW)
        self.assertLessEqual(line.index(TO_ARROW), server.LOG_MIN_NAME_WIDTH + 1)




if __name__ == '__main__':
    unittest.main()
