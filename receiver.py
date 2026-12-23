'''
Author: Ben Ross
Date: 21/01/2022
Outline:
Holds the class for receiving messages from the server. It runs on it's own thread.
'''

# Python Imports
from collections.abc import Callable
from socket import socket
from threading import Condition, Thread

# Local Imports
from crypto.aes.aes import aes_decrypt
from protocol import Protocol

# Global Variables
RECV_BUFFER_SIZE: int = 64 * 1024
WAIT_CHECK_INTERVAL: float = 0.5  # how often a thread waiting for a message rechecks whether it should stop
MAX_FRAME_SIZE: int = 1024 * 1024 * 101  # peers cap sends at 100 MB, plus some headroom
PREKEY_REQUEST_PREFIX: bytes = b'{"cmd":"PrekeyRequest"'  # how Protocol.encode starts one


class Receiver(Thread):
    '''Listens for incoming messages from the server'''

    def __init__(self, sock, client_connections: list, on_disconnect: Callable[[], None] | None = None) -> None:
        super().__init__(daemon=True)

        self.sock: socket = sock
        self.msg_queue: dict[str, list[bytes]] = {}
        self.client_connections = client_connections
        self.shared_key: bytes = b''
        self.on_disconnect: Callable[[], None] | None = on_disconnect  # called (on this thread) if the server goes away
        # Called (on this thread) with each PrekeyRequest from the server, instead of queueing it: nothing
        # is waiting for one, and it may arrive before this user has opened a chat with whoever sent it
        self.on_prekey_request: Callable[[bytes], None] | None = None

        self.running: bool = True
        # Notified whenever a message is queued (or receiving stops), so threads waiting for a
        # message can sleep instead of checking the queue over and over
        self.message_arrived: Condition = Condition()
        self.messages_received: int = 0  # lets a waiting thread tell whether anything new has arrived

    def wait_for(self, has_message: Callable[[], bool], timeout: float = WAIT_CHECK_INTERVAL) -> bool:
        '''Sleeps until has_message() is true, receiving stops, or timeout seconds pass.
        Returns has_message().'''
        with self.message_arrived:
            self.message_arrived.wait_for(lambda: has_message() or not self.running, timeout)
        return has_message()

    def stop(self) -> None:
        '''Stops receiving, and wakes any thread waiting for a message so it can notice.'''
        self.running = False
        with self.message_arrived:
            self.message_arrived.notify_all()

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
        '''Receives one message from the server and unpacks its envelope into (sender, message).
        Returns ('', b'') if the connection closed or the server sent something invalid: a
        message that fails to decrypt or unpack means the stream can't be trusted any more.'''
        size_bytes: bytes = self.receive_exactly(4)  # get the size of the data
        if len(size_bytes) < 4:
            return ('', b'')

        data_size: int = int.from_bytes(size_bytes, 'big')
        if data_size == 0 or data_size > MAX_FRAME_SIZE:
            print(f'Invalid message size from the server: {data_size}')
            return ('', b'')

        data: bytes = self.receive_exactly(data_size)
        if len(data) < data_size:
            return ('', b'')

        try:
            if self.shared_key:  # decrypt if the shared key has been established (after initECDHE_ECDSA)
                data = aes_decrypt(data, self.shared_key)
            return Protocol.unpack_envelope(data)
        except Exception as error:  # noqa: BLE001 - InvalidTag, ProtocolError, or anything else wrong with it
            print(f'Invalid message from the server: {error}')
            return ('', b'')

    def handle_recieved_data(self, message: bytes, sender: str) -> bool:
        '''Handles the data received. Return false, f no data was received
        (lost connection with the server), else true.'''
        if message == b'':  # lost connection with server
            return False

        # A PrekeyRequest isn't queued: nothing waits for one (see on_prekey_request). Only the server can
        # send one, since the server sets the sender of every message it relays from another user
        if sender == Protocol.SERVER_UID and message.startswith(PREKEY_REQUEST_PREFIX):
            if self.on_prekey_request is not None:
                self.on_prekey_request(message)
            return True

        # setdefault rather than check-then-assign: connections hold on to these lists, so an
        # existing list must never be replaced, or messages appended to it would be lost
        with self.message_arrived:
            self.msg_queue.setdefault(sender, []).append(message)
            self.messages_received += 1
            self.message_arrived.notify_all()

        return True

    def run(self) -> None:
        '''Receives data from the server and displays it in the gui.'''
        sender: str
        message: bytes

        while self.running:
            try:
                sender, message = self.receive_data()
            except OSError:  # the socket was closed
                sender, message = '', b''

            if not self.handle_recieved_data(message, sender):
                if not self.running:  # the client closed the connection itself; nothing to report
                    return
                self.stop()

                for connection in list(self.client_connections):  # a copy: kill_instance removes from the list
                    connection.send_kill_command = False
                    connection.killed_by_server = True
                    connection.kill_instance()

                if self.on_disconnect is not None:
                    self.on_disconnect()
                return
