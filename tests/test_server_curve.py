'''Tests for the server choosing the curve: it names its curve first on every connection, and refuses
a handshake on any other. Run from the project root: ./venv/bin/python -m unittest tests.test_server_curve'''

# Python Imports
import io
import socket
import unittest
from contextlib import redirect_stdout

# Local Imports
from backend.server import ServerSocket
from crypto.ec.elliptic_curves import EllipticCurve
from protocol import Protocol, ProtocolError


class FakeServer:
    '''The parts of backend.server.Server that a ServerSocket uses before anyone logs in.'''

    def __init__(self, curve_name: str) -> None:
        self.curve_name = curve_name
        self.online: dict = {}

    def remove_connection(self, connection) -> None:
        pass


class TestServerCurve(unittest.TestCase):

    def test_the_default_is_the_strongest_curve(self):
        self.assertEqual(Protocol.DEFAULT_CURVE, 'P-521')

    def test_the_first_message_names_the_curve(self):
        server_end, client_end = socket.socketpair()
        self.addCleanup(client_end.close)
        server_socket = ServerSocket(server_end, '127.0.0.1:50000', FakeServer('P-384'))
        with redirect_stdout(io.StringIO()):  # the server's log
            server_socket.start()
            size = int.from_bytes(client_end.recv(4, socket.MSG_WAITALL), 'big')
            sender, data = Protocol.unpack_envelope(client_end.recv(size, socket.MSG_WAITALL))
            client_end.close()
            server_socket.join(5)
        self.assertEqual(sender, Protocol.SERVER_UID)
        self.assertEqual(Protocol.decode(data, expected='ServerCurve'), {'cmd': 'ServerCurve', 'curve_name': 'P-384'})

    def test_a_handshake_on_another_curve_is_refused(self):
        server_socket = ServerSocket(None, '127.0.0.1:50000', FakeServer('P-521'))  # type: ignore[arg-type]
        hello = {'curve_name': 'P-256', 'client_ephemeral_public': EllipticCurve('P-256').generate_key_pair().public}
        with self.assertRaisesRegex(ProtocolError, 'This server uses P-521, not P-256'):
            server_socket.initial_ecdhe_ecdsa(hello)
        self.assertEqual(server_socket.shared_key, b'')


if __name__ == '__main__':
    unittest.main()
