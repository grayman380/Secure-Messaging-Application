'''Tests for Huffman compression and for sending and receiving files over a Connection.
No server is needed. Run from the project root: ./venv/bin/python -m unittest tests.test_file_transfer'''

# Python Imports
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

# Local Imports
from connections import (
    FILENAME_END,
    FILENAME_START,
    SENDER_SYSTEM,
    Connection,
    Peer,
    path_from_command,
    safe_filename,
)
from crypto.aes.aes import InvalidTag
from crypto.huffman import compress, decompress
from receiver import Receiver

SAMPLES: list[bytes] = [
    b'', b'a', b'aaaa', b'ab', b'hello world', bytes(range(256)), b'\x00' * 1000,
    ('The quick brown fox jumps over the lazy dog. ' * 200).encode(), os.urandom(5000),
]


class TestHuffman(unittest.TestCase):

    def test_round_trips_with_both_trees(self):
        for data in SAMPLES:
            for custom_tree in (True, False):
                with self.subTest(data=data[:16], custom_tree=custom_tree):
                    self.assertEqual(decompress(compress(data, custom_tree)), data)

    def test_every_length_up_to_a_few_bytes(self):  # exercises every amount of padding
        for length in range(1, 33):
            data = bytes((i * 37) % 5 for i in range(length))
            self.assertEqual(decompress(compress(data, True)), data)
            self.assertEqual(decompress(compress(data)), data)

    def test_text_gets_smaller(self):
        text = ('Secure messaging over a double ratchet. ' * 500).encode()
        self.assertLess(len(compress(text, True)), len(text) * 0.7)

    def test_corrupt_data_is_rejected(self):
        for bad in (b'\x09\x80', b'\x00\xff\xff\xff', b'\x00\x80'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                decompress(bad)


def make_connection(display) -> Connection:
    '''A Connection with just enough set up to send and receive files: send_data is replaced,
    so nothing is encrypted or sent anywhere.'''
    connection = Connection.__new__(Connection)
    connection.peer = Peer('river-stone-violin', 'Bob')
    connection.display = display
    connection.sent = []
    connection.send_data = connection.sent.append
    return connection


class TestFileTransfer(unittest.TestCase):

    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.previous_dir = os.getcwd()
        os.chdir(self.folder.name)
        self.addCleanup(os.chdir, self.previous_dir)
        # Received files go in <data folder>/ReceivedFiles while SECURE_MESSENGER_DATA is set
        environment = mock.patch.dict(os.environ, {'SECURE_MESSENGER_DATA': self.folder.name})
        environment.start()
        self.addCleanup(environment.stop)
        self.shown: list[tuple[str, str]] = []
        self.connection = make_connection(lambda sender, message: self.shown.append((sender, message)))

    def send_and_receive(self, command: str) -> None:
        self.connection.send(command)
        while self.connection.sent:
            self.connection.receive_file(self.connection.sent.pop(0))

    def test_file_arrives_intact(self):
        contents = os.urandom(3000) + b'some text ' * 100
        with open('photo.jpg', 'wb') as file:
            file.write(contents)
        self.send_and_receive('<FILE> photo.jpg')
        with open('ReceivedFiles/photo.jpg', 'rb') as file:
            self.assertEqual(file.read(), contents)
        self.assertIn((SENDER_SYSTEM, "Sent 'photo.jpg'."), self.shown)
        # the peer sees it like any other message from them, not as a notice
        saved_as = os.path.join(self.folder.name, 'ReceivedFiles', 'photo.jpg')
        self.assertIn(('Bob', f'Sent a file: photo.jpg (saved as {saved_as})'), self.shown)

    def test_a_second_file_with_the_same_name_does_not_overwrite_the_first(self):
        for text in (b'first', b'second'):
            with open('notes.txt', 'wb') as file:
                file.write(text)
            self.send_and_receive('<FILE> notes.txt')
        with open('ReceivedFiles/notes.txt', 'rb') as first, open('ReceivedFiles/notes (2).txt', 'rb') as second:
            self.assertEqual((first.read(), second.read()), (b'first', b'second'))

    def test_peer_cannot_choose_where_the_file_goes(self):
        for name in (b'../../escaped.txt', b'/tmp/absolute.txt', b'..', b'$(touch pwned).txt'):
            self.connection.receive_file(FILENAME_START + name + FILENAME_END + compress(b'data', True))
        self.assertFalse(os.path.exists('escaped.txt'))
        self.assertFalse(os.path.exists('pwned'))
        self.assertEqual(sorted(os.listdir('ReceivedFiles')),
                         sorted(['escaped.txt', 'absolute.txt', 'received_file', '$(touch pwned).txt']))

    def test_unreadable_file_from_peer_is_reported_not_raised(self):
        self.connection.receive_file(FILENAME_START + b'x.txt' + FILENAME_END + b'\x00\xff\xff')
        self.assertIn((SENDER_SYSTEM, 'Bob sent a file that could not be read.'), self.shown)

    def test_missing_file_is_reported(self):
        self.connection.send('<FILE> nothing-here.txt')
        self.assertEqual(self.connection.sent, [])
        message: str = self.shown[-1][1]
        # A path without a folder is looked for in the current folder, and the message says where that is
        self.assertIn(f"There's no file at '{os.path.join(os.getcwd(), 'nothing-here.txt')}'", message)
        self.assertIn('drag the file into this window', message)

    def test_paths_typed_or_dragged_into_the_terminal(self):
        home = os.path.expanduser('~')
        self.assertEqual(path_from_command(' ~/My\\ File.txt'), f'{home}/My File.txt')
        self.assertEqual(path_from_command(' "/tmp/a b.txt"'), '/tmp/a b.txt')
        self.assertEqual(path_from_command(" /tmp/it's.txt"), "/tmp/it's.txt")

    def test_safe_filename(self):
        self.assertEqual(safe_filename('a/b/c.txt'), 'c.txt')
        self.assertEqual(safe_filename('.hidden'), 'hidden')
        self.assertEqual(safe_filename('\x1b[31mred.txt'), '[31mred.txt')
        self.assertEqual(safe_filename(''), 'received_file')


class FakeRatchet:
    '''Decrypts by returning the message as it is, except b'bad', which fails like a wrong key.'''

    def ratchet_decrypt(self, message: bytes) -> bytes:
        if message == b'bad':
            raise InvalidTag('Incorrect GMAC generated.')  # what the real ratchet raises
        return message


class TestReceiving(unittest.TestCase):

    def setUp(self) -> None:
        self.shown: list[tuple[str, str]] = []
        self.receiver = Receiver(None, [])  # never started: tests queue messages themselves
        self.connection = make_connection(lambda sender, message: self.shown.append((sender, message)))
        self.connection.receiver = self.receiver
        self.connection.running = True
        self.connection.double_ratchet = FakeRatchet()
        self.connection.ratchet_lock = threading.RLock()
        self.thread = threading.Thread(target=self.connection.get_data_from_peer, daemon=True)
        self.thread.start()
        self.addCleanup(self.receiver.stop)

    def wait_for_shown(self, count: int) -> None:
        end = time.monotonic() + 5
        while len(self.shown) < count and time.monotonic() < end:
            time.sleep(0.01)

    def test_a_message_that_cant_be_decrypted_doesnt_stop_later_ones(self):
        for message in (b'one', b'bad', b'two'):
            self.receiver.handle_recieved_data(message, self.connection.peer.uid)
        self.wait_for_shown(3)
        self.assertEqual(self.shown, [('Bob', 'one'),
                                      (SENDER_SYSTEM, "A message from Bob couldn't be decrypted, so it was skipped."),
                                      ('Bob', 'two')])
        self.assertTrue(self.thread.is_alive())

    def test_messages_are_picked_up_straight_away_without_polling(self):
        start = time.monotonic()
        self.receiver.handle_recieved_data(b'quick', self.connection.peer.uid)
        self.wait_for_shown(1)
        self.assertEqual(self.shown, [('Bob', 'quick')])
        self.assertLess(time.monotonic() - start, 0.2)  # woken by the receiver, not by a timeout

    def test_stopping_the_receiver_ends_the_thread(self):
        self.receiver.stop()
        self.thread.join(2)
        self.assertFalse(self.thread.is_alive())


if __name__ == '__main__':
    unittest.main()
