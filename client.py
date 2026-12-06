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
import socket
import time
from argparse import ArgumentParser
from collections.abc import Callable
from hashlib import pbkdf2_hmac
from secrets import token_bytes
from string import ascii_lowercase, digits

# Local Imports
from connections import Connection, Peer
from crypto.aes import aes_encrypt
from crypto.elliptic_curves import EllipticCurve, EllipticCurveKeys
from crypto.helpful_functions import int_to_bytes
from protocol import Protocol
from receiver import Receiver

# Global Variables
CHARACTER_SET: set[str] = set(ascii_lowercase + digits)
SERVER_UID: str = '0'*16
NO_OF_OKs: int = 20
SERVER_RESPONSE_TIMEOUT: float = 30.0  # seconds to wait for the server to answer a request
CONNECT_TIMEOUT: float = 10.0
# Prekey bundles also come from the server, but they're for the Connection that asked for them, not
# replies to the client's requests (a bundle can arrive late, after its connection stopped waiting)
PREKEY_BUNDLE_PREFIX: bytes = b'{"cmd":"PrekeyBundle"'


class ClientError(Exception):
    '''Something went wrong that the user should be told about. str(error) is the message to show.'''


class Client:
    '''The main class for a client. Allows a user to login to the messaging application and
    open connections with other users.'''

    #####################################################################################
    # ADMINISTRATIVE METHODS
    def __init__(self, host: str, port: int, curve_name: str) -> None:
        self.host: str = host
        self.port: int = port
        self.curve_name = curve_name

        self.uid: str = ''
        self.connections: list[Connection] = []
        self.shared_key: bytes = b''
        self.registered_this_session: bool = False
        self.receiver: Receiver | None = None
        self.sock: socket.socket | None = None

    def connect(self, on_disconnect: Callable[[], None] | None = None) -> None:
        '''Connects to the server, starts receiving, and performs the initial key exchange.
        on_disconnect is called (from the receiver's thread) if the server later goes away.'''
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT)
            self.sock.settimeout(None)
        except OSError as error:
            raise ClientError(f'Could not connect to the server at {self.host}:{self.port} '
                              f'({error.strerror or error}).') from error

        # Create and start receive thread
        self.receiver = Receiver(self.sock, self.connections, on_disconnect)
        self.receiver.start()
        self.msg_queue: dict[str, list[bytes]] = self.receiver.msg_queue

        # Perform the initial Diffie-Hellman exchange
        try:
            self.initial_ecdhe_ecdsa()
        except ClientError:
            raise
        except Exception as error:
            raise ClientError(f'Could not set up a secure connection with the server ({error}).') from error
        self.receiver.shared_key = self.shared_key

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
        '''Checks if the given string uid is valid. Returns an empty string if it
        is, and an error message if it isn't'''
        if len(uid) != 16:
            to_return: str = str(abs(len(uid) - 16)) + ' character(s) too '
            return to_return + 'short' if len(uid) < 16 else to_return + 'long'

        invalid_chars: list[str] = [char for char in uid if char not in CHARACTER_SET]
        if invalid_chars:
            return "'" + "' '".join(invalid_chars) + "' are not valid"

        if self.uid and self.uid == uid:  # check to see if you're requesting your own uid
            return 'Cannot enter your own unique ID'

        return ''  # valid

    @staticmethod
    def identity_key_path(uid: str) -> str:
        '''Where the identity keys for uid are kept on this computer.'''
        return f'IdentityKeys/{uid}_IKs.json'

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
        if error := self.is_uid_invalid(uid):
            raise ClientError(f'That unique ID is invalid: {error}.')
        if not os.path.exists(self.identity_key_path(uid)):
            raise ClientError("This computer doesn't have the identity keys for that unique ID, "
                              'so it can only log in on the computer it was registered on.')

        # Tell the server the uid the user is trying to log in as, then the password
        self.send_data_to_server(Protocol.encode('LoginUID', uid=uid))
        self.send_data_to_server(Protocol.encode('LoginPassword', password=password))

        if self.get_data_from_server().decode() != 'Login Successful':
            raise ClientError('Login failed. Check your unique ID and password. '
                              '(An ID that is already logged in somewhere else also cannot log in.)')

        self.uid = uid
        self.registered_this_session = False
        self.generate_and_send_prekeys_to_server()

    def register(self, password: str) -> str:
        '''Registers a new account with the given password. Returns the unique ID the
        server generated for it. Raises ClientError if registration fails.'''
        # Request a uid that has not been previously registered. This becomes the user's uid
        self.send_data_to_server(Protocol.encode('RegisterUID'))
        uid: str = self.get_data_from_server().decode()
        if self.is_uid_invalid(uid):
            raise ClientError('The server sent back an invalid unique ID.')

        # Generate and save IK
        os.makedirs('IdentityKeys', exist_ok=True)
        key_dict: dict[str, dict[str, int]] = EllipticCurve.generate_keys_for_all_curves()
        with open(self.identity_key_path(uid), 'w') as file:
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
        self.generate_and_send_prekeys_to_server()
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
            self.shared_key, self.ec, self.IK, self.SPK, self.OKs, self.connections,
            display=display
        )

    #####################################################################################
    # ENCRPYTION METHODS
    def initial_ecdhe_ecdsa(self):
        '''Ephemeral ECDH signed with ECDSA with the server'''
        # Choose curve parameter and create ec object
        self.ec: EllipticCurve = EllipticCurve(self.curve_name)

        # Generate random integer and point on curve
        ephemeral_keys: EllipticCurveKeys = self.ec.generate_key_pair()

        # Send the curve name and ephemeral public key
        self.send_data_to_server(Protocol.encode('InitDiffieHellman', curve_name=self.curve_name,
                                                 client_ephemeral_public=ephemeral_keys.public))

        # Validate the server's response and unload it into the relevant data
        data_dict: dict = Protocol.decode(self.get_data_from_server(), self.ec, expected='ServerHello')
        public_iks: tuple[int, int] = data_dict['public_IKs']
        public_eks: tuple[int, int] = data_dict['public_EKs']
        document: bytes = data_dict['document']
        signature: bytes = data_dict['signature']

        # Verify signature
        is_signature_valid: bool = self.ec.verify(signature, document, public_iks)
        if not is_signature_valid:
            raise ClientError("The server's signature is invalid.")

        # Perform Diffie-Hellman and generate shared secret
        dh_output: bytes = self.ec.encode_point(self.ec.multiply(ephemeral_keys.private, public_eks))
        self.shared_key: bytes = pbkdf2_hmac('sha3_256', dh_output, bytes(16), 100000)  # 256 bit key

    def generate_and_send_prekeys_to_server(self):
        '''Generates and sends the user's IK (Identity Public Key), SPK (Signed Prekey Key),
        Sig (Prekey signature), and OPKs (One-time prekeys). Only generates IK if the
        user has registered this session.
        '''
        # Load IK from file
        with open(self.identity_key_path(self.uid), 'r') as file:
            key_from_file = json.load(file)[self.curve_name]
        self.IK: EllipticCurveKeys = EllipticCurveKeys(key_from_file['CompressedPublic'],
                                                       key_from_file['Private'], self.ec)

        # Generat the rest of the prekeys
        self.SPK: EllipticCurveKeys = self.ec.generate_key_pair()
        self.Sig: bytes = self.ec.sign(self.SPK.compressed_public_key_as_bytes(), self.IK.private)
        self.OKs = [self.ec.generate_key_pair() for _ in range(NO_OF_OKs)]

        # Send the prekey bundle
        self.send_data_to_server(Protocol.encode('SharePrekeyBundle', encoded_SPK=self.ec.encode_point(self.SPK.public),
                                                 signature=self.Sig, OPKs=[ok.public for ok in self.OKs]))


if __name__ == '__main__':
    parser: ArgumentParser = ArgumentParser(description='Messaging Application: Client')
    parser.add_argument('host', help='Interface the server listens at')
    parser.add_argument('-p', metavar='PORT', type=int, default=6174, help='TCP port (default 6174)')
    parser.add_argument('-c', metavar='CURVE', type=str, default='P-521', choices=Protocol.SUPPORTED_CURVES,
                        help='Curve Parameter (default P-521)')
    args = parser.parse_args()

    from terminal_ui import (
        MessengerApp,  # imported here so the Client class can be used without Textual
    )

    client: Client = Client(args.host, args.p, args.c)
    try:
        MessengerApp(client).run()
    finally:
        client.close()
