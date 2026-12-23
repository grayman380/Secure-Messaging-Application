'''
Author: Ben Ross
Date: 26/12/21
Outline:
This file holds all of the logic for running the
server of the application.'''

# Python Imports
import socket
import sqlite3
import time
from argparse import ArgumentParser
from hashlib import pbkdf2_hmac
from json import dump, load
from os import path
from secrets import choice, compare_digest, token_bytes
from subprocess import PIPE, Popen
from threading import Lock, Thread

# Local Imports
from crypto.aes.aes import aes_decrypt, aes_encrypt
from crypto.ec.elliptic_curves import EllipticCurve, EllipticCurveKeys, Point
from crypto.server_words import load_words, server_words
from protocol import Protocol, ProtocolError

# Global Variables
SERVER_UID: str = Protocol.SERVER_UID
SERVER_KEYS_PATH: str = './backend/ServerKeys.json'
RECV_BUFFER_SIZE: int = 64 * 1024
MAX_FRAME_SIZE: int = 1024 * 1024 * 101  # the client caps sends at 100 MB, plus some headroom

# Which commands a client may send at each stage of its session
PRE_LOGIN_COMMANDS: set[str] = {'RegisterUID', 'RegisterPassword', 'LoginUID', 'LoginPassword'}
LOGGED_IN_COMMANDS: set[str] = {'QueryUID', 'EstablishConnection', 'SharePrekeys'}
# Each request makes the user asked spend about 0.15 s making keys (at P-521), so a user can only ask
# the same person again once this long has passed, unless their last request was answered
PREKEY_REQUEST_INTERVAL: float = 10.0  # seconds

# The message log has a line per message, named for the client it's to or from:
#     nurse-novel-chronic ──> LoginUID(uid=nurse-novel-chronic)    the client sent it to the server
#     nurse-novel-chronic <── "Login Successful"                   the server sent it to the client
#     nurse-novel-chronic ──> tomorrow-level-reduce: <72 bytes>    the server passed it on to another user
# Names are padded to the longest seen so far, so the arrows line up without a lot of empty space
TO_ARROW, FROM_ARROW = '──>', '<──'
LOG_MIN_NAME_WIDTH: int = len('127.0.0.1:12345')
log_name_width: int = LOG_MIN_NAME_WIDTH


def refresh_server_keys():
    '''Generates new elliptic curve keys for each curve size and saves them. This changes the
    server's words, so the new ones have to be shared with the people who use it.'''
    print('Generating New Server Keys... ', end='', flush=True)
    key_dict: dict[str, dict[str, int]] = EllipticCurve.generate_keys_for_all_curves()
    with open(SERVER_KEYS_PATH, 'w') as file:
        dump(key_dict, file)
    print('Done')


def load_public_keys() -> dict[str, bytes]:
    '''The server's public identity keys, {curve name: compressed point}, as sent in a ServerHello.'''
    with open(SERVER_KEYS_PATH, 'r') as file:
        key_dict: dict[str, dict[str, int]] = load(file)
    return {name: keys['CompressedPublic'].to_bytes(EllipticCurve(name).cpwps, 'big') for name, keys in key_dict.items()}

def bold(text: str) -> str:
    return f'\033[1m{text}\033[22m'


def format_address(sockname: tuple) -> str:
    '''host:port, with brackets around an IPv6 host.'''
    host, port = sockname[0], sockname[1]
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def log_message(client: str, arrow: str, data: bytes, relayed_to: str = '') -> None:
    '''Prints a line of the message log (see the top of this file). client is a uid, or the address
    of a client that hasn't logged in yet, which is shown in bold. arrow is TO_ARROW for a message to
    the server, or to relayed_to, and FROM_ARROW for one from the server.'''
    global log_name_width
    log_name_width = max(log_name_width, len(client))
    padding: str = ' ' * (log_name_width - len(client))  # outside the bold: escape codes take up no room
    name: str = client if Protocol.is_user_uid(client) else bold(client)
    to: str = f'{relayed_to}: ' if relayed_to else ''
    print(f'{name}{padding} {arrow} {to}{Protocol.describe(data)}')


class ServerSocket(Thread):

    def __init__(self, sock: socket.socket, sockname: str, server):
        super().__init__(daemon=True)
        self.sock: socket.socket = sock
        self.sockname: str = sockname
        self.server: Server = server

        self.running: bool = True
        self.uid: str = ''
        self.shared_key: bytes = b''
        self.registered_this_session: bool
        self.comp_public_IK: bytes
        # Users waiting for this user's one-time prekeys: {their uid: time.monotonic() when they asked}.
        # SharePrekeys is only passed on to someone in here, so this user can't send bundles to anyone
        self.prekey_requests: dict[str, float] = {}
        # Other users' threads pass messages on to this user while this one replies to them. Each message
        # has to reach the socket whole, or the user reads part of one as the length of the next
        self.send_lock: Lock = Lock()

    #####################################################################################
    # SERVER COMMAND METHODS
    def send_curve(self) -> None:
        '''Tells the client which curve this server uses: the first message on every connection.'''
        self.send_data(Protocol.encode('ServerCurve', curve_name=self.server.curve_name))

    def initial_ecdhe_ecdsa(self, data_dict: dict) -> None:
        '''Ephemeral ECDH signed with ECDSA'''
        # Unload the curve name and the client's ephemeral public key
        curve_name: str = data_dict['curve_name']
        client_ephemeral_public: Point = data_dict['client_ephemeral_public']
        if curve_name != self.server.curve_name:  # everyone on a server must use its curve (see ServerCurve)
            raise ProtocolError(f'This server uses {self.server.curve_name}, not {curve_name}')

        # Build ec object and load keys from file
        with open(SERVER_KEYS_PATH, 'r') as file:
            key_from_file = load(file)[curve_name]
        self.ec: EllipticCurve = EllipticCurve(curve_name)
        self.keys: EllipticCurveKeys = EllipticCurveKeys(key_from_file['CompressedPublic'],
                                                         key_from_file['Private'], self.ec)

        # Generate random integer and point on curve. Build document and sign it together with both
        # ephemeral keys, so the signature only fits this handshake
        ephemeral_keys: EllipticCurveKeys = self.ec.generate_key_pair()
        document: bytes = token_bytes(16) + bytes.fromhex('5341564557494e53544f4e534d495448')
        signed_data: bytes = Protocol.server_hello_signed_data(self.ec, document, client_ephemeral_public,
                                                               ephemeral_keys.public)
        signature: bytes = self.ec.sign(signed_data, self.keys.private)

        # Send the server's public keys (one per curve), ephemeral public key, the document and signature
        self.send_data(Protocol.encode('ServerHello', server_keys=self.server.encoded_public_keys,
                                       public_EKs=ephemeral_keys.public,
                                       document=document, signature=signature))

        # Generate the shared key by multiplying the client's point by your random integer
        dh_output: bytes = self.ec.encode_point(ephemeral_keys.private * client_ephemeral_public)
        self.shared_key: bytes = pbkdf2_hmac('sha3_256', dh_output, bytes(16), 100000)   # 256 bit key

    def register_uid_command(self) -> None:
        '''Handles the RegisterUID command from the client.
        Generates a fresh, unused uid, saves it, and sends it to them.'''
        self.uid = self.server.generate_unused_uid()
        self.send_data(self.uid.encode())

    def register_password_command(self, data_dict: dict) -> None:
        '''Handles the RegisterPassword command from the client.
        Receives a salt, hashed password and public identity keys for each curve size
        and adds them to the server's database.'''
        salt: bytes = data_dict['salt']
        hashed_password: bytes = data_dict['hashed_password']
        public_iks: dict[str, bytes] = data_dict['public_IKs']
        self.comp_public_IK: bytes = public_iks[self.ec.name]

        if self.server.add_login_to_database(self.uid, salt, hashed_password, public_iks):
            self.registered_this_session = True
            self.send_data(b'Registration Successful')
            self.server.online[self.uid] = self
        else:
            self.send_data(b'Registration Failed.')

    def login_uid_command(self, data_dict: dict) -> None:
        '''Handles the LoginUID command from the client. Simply saves the uid the client sent.'''
        self.uid: str = data_dict['uid']

    def login_password_command(self, data_dict: dict) -> None:
        '''Handles the LoginPassword command from the client.
        Recevies a password from the client and checks if it matches the password that the server
        has saved in it's database corresponding to the uid the client send with the LoginUID
        command. Also gets the user's identity key from the databse if it matches.'''
        password: str = data_dict['password']

        if self.server.check_if_password_matches(self.uid, password):
            self.registered_this_session = False
            self.server.online[self.uid] = self
            self.comp_public_IK = self.server.get_public_ik_from_database(self.uid, self.ec.name)
            self.send_data(b'Login Successful')
        else:
            self.send_data(b'Login Failed.')

    def query_uid_command(self, data_dict: dict) -> None:
        '''Handles the QueryUID command from the client.
        Receives a uid from the client that the server checks against it's list of
        currently active clients.'''
        self.send_data(b'online' if data_dict['uid'] in self.server.online else b'offline')

    def establish_connection_command(self, data_dict: dict) -> None:
        '''Handles EstablishConnection from Alice: she wants to start a chat with peer_uid (Bob).

        1. Find Bob in self.server.online. If he's offline (or is Alice), print why and return, as now
        2. If Bob's prekey_requests has Alice from less than PREKEY_REQUEST_INTERVAL ago, ignore this one
        3. Otherwise record bob.prekey_requests[self.uid] = time.monotonic(), and send Bob a
           PrekeyRequest with peer_uid = self.uid: bob.send_data(...), as relaying does'''
        requested: str = data_dict['peer_uid']

        # 1: Bob has to be online to make prekeys
        bob: ServerSocket | None = self.server.online.get(requested)
        if bob is None or bob is self:
            print(f'{self.uid} asked to chat with {requested}, who is offline (or is them)')
            return

        # 2: Each request makes Bob spend time making keys, so the same user can't ask again straight away
        asked_at: float | None = bob.prekey_requests.get(self.uid)
        if asked_at is not None and time.monotonic() - asked_at < PREKEY_REQUEST_INTERVAL:
            print(f'{self.uid} asked {requested} for prekeys again too soon: ignored')
            return

        # 3: Note the request, so Bob's answer is only passed on to the user who asked
        bob.prekey_requests[self.uid] = time.monotonic()
        bob.send_data(Protocol.encode('PrekeyRequest', peer_uid=self.uid))

    def share_prekeys_command(self, data_dict: dict) -> None:
        '''Handles SharePrekeys from Bob: one-time prekeys he made for peer_uid (Alice).

        1. Remove peer_uid from self.prekey_requests. If they weren't there, Alice never asked (or it was
           already answered): ignore it
        2. Check signature with Bob's identity key (self.comp_public_IK) over
           Protocol.prekey_signed_data(self.ec, peer_uid, OPK, PQPK). If it fails, raise ProtocolError.
           Alice checks it too: this only stops a bad bundle sooner
        3. If Alice is still online, send her a PrekeyBundle: peer_uid = self.uid, IPK = self.comp_public_IK,
           OPK, PQPK, signature'''
        requester: str = data_dict['peer_uid']

        # 1: Only pass on prekeys someone asked for. Ignored rather than refused: if Alice asked again
        # before Bob answered, both of his answers arrive for one request, and he's done nothing wrong
        if self.prekey_requests.pop(requester, None) is None:
            print(f'{self.uid} sent prekeys {requester} did not ask for (or already has): ignored')
            return

        # 2: Check Bob signed them, for this requester. An honest client never sends a bad signature
        signed_data: bytes = Protocol.prekey_signed_data(self.ec, requester, data_dict['OPK'], data_dict['PQPK'])
        if not self.ec.verify(data_dict['signature'], signed_data, self.ec.decode_point(self.comp_public_IK)):
            raise ProtocolError(f'Prekeys for {requester} are not signed with the identity key of {self.uid}')

        # 3: Alice may have gone offline while Bob was making them
        alice: ServerSocket | None = self.server.online.get(requester)
        if alice is None:
            print(f'{requester} went offline before {self.uid} shared their prekeys')
            return
        alice.send_data(Protocol.encode('PrekeyBundle', peer_uid=self.uid, IPK=self.comp_public_IK,
                                        OPK=data_dict['OPK'], PQPK=data_dict['PQPK'],
                                        signature=data_dict['signature']))

    def handle_server_data(self, data: bytes) -> None:
        '''Handles all of the logic for server tasks'''
        log_message(self.uid or self.sockname, TO_ARROW, data)

        # Only accept the commands that make sense at this stage of the session
        if not self.shared_key:
            expected: set[str] = {'InitDiffieHellman'}
        elif self.is_logged_in():
            expected = LOGGED_IN_COMMANDS
        else:
            expected = PRE_LOGIN_COMMANDS

        data_dict: dict = Protocol.decode(data, getattr(self, 'ec', None), expected)
        match data_dict['cmd']:
            case 'InitDiffieHellman':  # client is establishing a shared key
                self.initial_ecdhe_ecdsa(data_dict)

            case 'RegisterUID':  # client wants to register (client is requesting a uid)
                self.register_uid_command()

            case 'RegisterPassword':  # client is inputting a password to be registered
                self.register_password_command(data_dict)

            case 'LoginUID':  # client wants to login (client is inputting a uid to login)
                self.login_uid_command(data_dict)

            case 'LoginPassword':  # client is inputting a password to login
                self.login_password_command(data_dict)

            case 'QueryUID':  # client is aksing the server is a uid (another client) is online
                self.query_uid_command(data_dict)

            case 'EstablishConnection':  # client (Alice) wants to start a chat
                self.establish_connection_command(data_dict)

            case 'SharePrekeys':  # client (Bob) is answering a PrekeyRequest
                self.share_prekeys_command(data_dict)

            case _:
                raise ProtocolError(f"Invalid Command Given: {data_dict['cmd']}")

    #####################################################################################
    # SENDING DATA METHODS
    def send_data(self, data: bytes, sender: str = SERVER_UID) -> None:
        '''Sends some data to the socket (user). The sender is also noted.'''
        if sender == SERVER_UID:
            log_message(self.uid or self.sockname, FROM_ARROW, data)
        else:  # passing on a message from another user
            log_message(sender, TO_ARROW, data, relayed_to=self.uid)

        envelope: bytes = Protocol.pack_envelope(sender, data)
        encrypted_data: bytes = aes_encrypt(envelope, self.shared_key) if self.shared_key else envelope

        data_length: bytes = len(encrypted_data).to_bytes(4, 'big')
        with self.send_lock:
            self.sock.sendall(data_length + encrypted_data)

    #####################################################################################
    # RECEIVING DATA METHODS
    def is_logged_in(self) -> bool:
        '''Whether this socket has completed login or registration. self.uid alone isn't enough:
        it is set by LoginUID before the password has been checked.'''
        return bool(self.uid) and self.server.online.get(self.uid) is self

    def handle_peer_to_peer_data(self, message: bytes, recipient: str) -> None:
        '''Handles all of the logic for relaying a message to another client.'''
        if not self.is_logged_in():
            raise ProtocolError('Must be logged in to message other users')

        if recipient in self.server.online:
            self.server.online[recipient].send_data(message, self.uid)  # pass it on
        else:
            print(f'User: {recipient} is not online')

    def process_received_data(self, recipient: str, message: bytes) -> bool:
        '''Anaylses the data received and acts accordingly.
        Return false, if no data was received (lost connection
        with the client), else true'''
        if message == b'':
            return False

        if recipient == SERVER_UID:  # data for the server
            self.handle_server_data(message)
        else:                        # data for another user
            self.handle_peer_to_peer_data(message, recipient)

        return True

    def receive_exactly(self, size: int) -> bytes:
        '''Reads exactly size bytes from the socket. Returns fewer only if the connection closed.'''
        data_array: bytearray = bytearray()
        while len(data_array) < size:
            chunk: bytes = self.sock.recv(min(RECV_BUFFER_SIZE, size - len(data_array)))
            if not chunk:  # connection closed
                break
            data_array += chunk
        return bytes(data_array)

    def receive_data(self) -> tuple[str, bytes]:
        '''Receives one message from the socket (user). Returns ('', b'') if the connection closed.'''
        size_bytes: bytes = self.receive_exactly(4)  # get the size of the data
        if len(size_bytes) < 4:
            return ('', b'')

        data_size: int = int.from_bytes(size_bytes, 'big')
        if data_size == 0 or data_size > MAX_FRAME_SIZE:
            raise ProtocolError(f'Invalid message size: {data_size}')

        data: bytes = self.receive_exactly(data_size)
        if len(data) < data_size:
            return ('', b'')

        if self.shared_key:  # decrypt if the shared key has been established (after initECDHE_ECDSA)
            data = aes_decrypt(data, self.shared_key)
        return Protocol.unpack_envelope(data)

    def disconnect(self) -> None:
        '''Closes the socket and removes this client from the server's records.'''
        self.running = False
        self.sock.close()
        if self.is_logged_in():
            del self.server.online[self.uid]
        self.server.remove_connection(self)

    def run(self):
        recipient: str
        message: bytes

        try:
            self.send_curve()
        except OSError:  # the client has already gone
            self.disconnect()

        while self.running:
            try:
                recipient, message = self.receive_data()
                if not self.process_received_data(recipient, message):
                    print(f'\n{self.uid or bold(self.sockname)} has closed the connection')
                    self.disconnect()
            except OSError:  # socket closed
                self.disconnect()
            except Exception as error:  # noqa: BLE001 - any bad message (incl. InvalidTag) drops this client
                print(f'\nDropping {self.uid or bold(self.sockname)}: {type(error).__name__}: {error}')
                self.disconnect()


class Server(Thread):

    def __init__(self, host, port, curve_name: str = Protocol.DEFAULT_CURVE) -> None:
        super().__init__(daemon=True)
        self.host: str = host
        self.port: int = port
        self.curve_name: str = curve_name  # every client of this server uses it: see ServerCurve

        self.connections: list[ServerSocket] = []
        self.online: dict[str, ServerSocket] = {}
        self.conversation_requests: set[tuple[str, str]] = set()

        self.running: bool = True

        # The public identity keys, sent in every ServerHello, and the words they give
        self.encoded_public_keys: dict[str, bytes] = load_public_keys()
        self.words: list[str] = server_words(self.encoded_public_keys)

        # Database stuff
        self.setup_database()

    def setup_database(self) -> None:
        '''Sets up the database using sqlite3'''
        database_exists: bool = path.exists('./backend/database.db')

        self.conn = sqlite3.connect('./backend/database.db', check_same_thread=False)
        self.cursor = self.conn.cursor()

        if not database_exists:
            with self.conn:
                self.cursor.execute('''CREATE TABLE logins (uid text, salt text,
                password text, ik_224 text, ik_256 text, ik_384 text, ik_521 text)''')

    def add_login_to_database(self, uid: str, salt: bytes, hashed_password: bytes,
                              public_iks: dict[str, bytes]) -> bool:
        '''Takes a uid and password has strings, hashes and salts the password correctly, then stores in the database.
        Returns true if successful, false if uid already exists.'''
        with self.conn:
            self.cursor.execute('SELECT * FROM logins WHERE uid=:uid', {'uid': uid})
            if self.cursor.fetchone() is not None:  # if login already exists
                return False

            self.cursor.execute('''INSERT INTO logins VALUES (:uid, :salt, :password, :ik_224,
                                    :ik_256, :ik_384, :ik_521)''', {
                                        'uid': uid,
                                        'salt': salt.hex(),
                                        'password': hashed_password.hex(),
                                        'ik_224': public_iks['P-224'].hex(),
                                        'ik_256': public_iks['P-256'].hex(),
                                        'ik_384': public_iks['P-384'].hex(),
                                        'ik_521': public_iks['P-521'].hex()
                                    })

        return True

    def check_if_password_matches(self, uid: str, password: str) -> bool:
        '''Returns whether or not the password entered matches the database given a uid.
        This is done using a method that is safe from timing attacks.'''
        # if the uid is already online, the user shouldn't be able to log in
        if uid in self.online:
            return False

        with self.conn:
            self.cursor.execute('SELECT * FROM logins WHERE uid=:uid', {'uid': uid})
        result: tuple[str, str, str] | None = self.cursor.fetchone()

        if result is None:  # uid isn't in the database, so return a fail
            return False

        salt: bytes = bytes.fromhex(result[1])
        correct_password: bytes = bytes.fromhex(result[2])

        entered_password: bytes = pbkdf2_hmac('sha3_512', password.encode(), salt, 100000)

        return compare_digest(entered_password, correct_password)

    def get_public_ik_from_database(self, uid: str, curve_name: str) -> bytes:
        '''Returns the compressed public IK that is associated with the given uid.
        Entry is guaranteed to exists as the method is only called after previous checks'''
        column_name: str = 'ik_' + curve_name[-3:]
        with self.conn:
            self.cursor.execute('SELECT ' + column_name + ' FROM logins WHERE uid=:uid', {'uid': uid})
        return bytes.fromhex(self.cursor.fetchone()[0])

    def generate_unused_uid(self) -> str:
        '''Randomly generates a new uid that hasn't be registered before.'''
        def generate_random_uid() -> str:  # e.g. 'maple-orbit-tunnel': see Protocol.UID_WORD_COUNT
            return Protocol.UID_SEPARATOR.join(choice(load_words()) for _ in range(Protocol.UID_WORD_COUNT))

        def is_uid_available(uid):
            with self.conn:
                self.cursor.execute('SELECT * FROM logins WHERE uid=:uid', {'uid': uid})
            return self.cursor.fetchone() is None

        while not is_uid_available(uid := generate_random_uid()):
            pass

        return uid

    def remove_connection(self, connection: ServerSocket) -> None:
        if connection in self.connections:
            self.connections.remove(connection)

    def run(self):
        self.sock: socket.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))

        self.sock.listen(1)
        print(f'Listening at {self.sock.getsockname()}, using curve {self.curve_name}')
        print(f"\nThis server's words are:  {' '.join(self.words)}\n"
              'Share them with the people who use this server, by a channel you trust (in person, a message\n'
              "you know is from you...). The app shows them when it connects, so people can check they've\n"
              'reached this server and not someone pretending to be it.\n')

        while self.running:
            # Accepting new connection
            sc, sockname = self.sock.accept()
            address: str = format_address(sockname)  # kept plain: log_message() bolds it, after padding
            print(f'\nAccepting new connection from {bold(address)}')

            # Add to the active connections before starting, so a client that is dropped
            # straight away (e.g. for a malformed first message) can be removed again.
            # Use sockname rather than sc.getpeername(), which fails once the socket is closed.
            server_socket: ServerSocket = ServerSocket(sc, address, self)  # Create a new thread
            self.connections.append(server_socket)
            server_socket.start()  # Start new thread
            print(f'Ready to receive message from {bold(address)}')


def exit(server: Server):
    while True:
        ipt = input('')

        if ipt == 'q':
            print('\nClosing all connections... ', end='', flush=True)

            for connection in server.connections:
                connection.running = False  # close connection
            print('Done')

            print('Shutting down the server')
            server.running = False  # stop the server thread
            return


if __name__ == '__main__':
    import os
    os.system('clear')

    parser: ArgumentParser = ArgumentParser(description='Chat App Server')
    parser.add_argument('-host', metavar='HOST', type=str, default='NoneGiven', help='IP Address')
    parser.add_argument('-port', metavar='PORT', type=int, default=6174, help='TCP port(default 6174)')
    parser.add_argument('-curve', metavar='CURVE', default=Protocol.DEFAULT_CURVE, choices=Protocol.SUPPORTED_CURVES,
                        help=f'The elliptic curve everyone on this server uses (default {Protocol.DEFAULT_CURVE}): '
                             + ', '.join(Protocol.SUPPORTED_CURVES))
    parser.add_argument('-refreshkeys', dest='refreshkeys', default=False, action='store_true',
                        help='Refresh the server\'s keys')

    args = parser.parse_args()

    # Deal with host
    if args.host == 'NoneGiven':
        # Bash command for getting this computer's IP address
        sp: Popen = Popen("ifconfig | grep 'inet ' | grep -v 127.0.0.1 | awk '{ print $2 }'", shell=True, stdout=PIPE)
        if sp.stdout is not None:
            args.host = sp.stdout.read()[:-1].decode()  # remove the newline character at the end
        else:
            args.host = 'localhost'  # default in case command goes wrong

    # Deal with refreshkeys
    if args.refreshkeys or not path.exists(SERVER_KEYS_PATH):
        refresh_server_keys()

    # Create and start server thread
    server = Server(args.host, args.port, args.curve)
    server.start()

    exit_thread: Thread = Thread(target=exit, args=(server,), daemon=True)
    exit_thread.start()
    exit_thread.join()
