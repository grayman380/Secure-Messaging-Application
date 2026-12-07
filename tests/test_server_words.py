'''Tests for server words (crypto/server_words.py) and how the client remembers servers whose words
the user has confirmed. Run from the project root: ./venv/bin/python -m unittest tests.test_server_words'''

# Python Imports
import os
import shutil
import tempfile
import unittest
from unittest import mock

# Local Imports
from client import Client
from crypto import server_words as words_module
from crypto.elliptic_curves import EllipticCurve
from crypto.server_words import (
    WORD_COUNT,
    load_words,
    server_fingerprint,
    server_words,
    words_from_fingerprint,
)
from paths import DATA_DIR_ENV
from protocol import Protocol


def random_server_keys() -> dict[str, bytes]:
    return {name: EllipticCurve(name).encode_point(EllipticCurve(name).generate_key_pair().public)
            for name in Protocol.SUPPORTED_CURVES}


class TestWords(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = random_server_keys()

    def test_six_words_from_the_list(self):
        words = server_words(self.keys)
        self.assertEqual(len(words), WORD_COUNT)
        self.assertTrue(set(words) <= set(load_words()))

    def test_the_same_keys_always_give_the_same_words(self):
        self.assertEqual(server_words(self.keys), server_words(dict(reversed(list(self.keys.items())))))

    def test_changing_any_one_key_changes_the_words(self):
        other = random_server_keys()
        for curve in Protocol.SUPPORTED_CURVES:
            with self.subTest(curve=curve):
                self.assertNotEqual(server_words(self.keys), server_words({**self.keys, curve: other[curve]}))

    def test_known_values(self):
        # Pins the word list and the way bits become words: if either changes, every server's words change
        self.assertEqual(words_from_fingerprint(bytes(32)), ['abandon'] * 6)
        self.assertEqual(words_from_fingerprint(b'\xff' * 32), ['zoo'] * 6)
        self.assertEqual(words_from_fingerprint((1 << 245).to_bytes(32, 'big')),  # the last bit of the first word
                         ['ability'] + ['abandon'] * 5)

    def test_a_changed_word_list_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            changed = os.path.join(folder, 'wordlist.txt')
            shutil.copyfile(words_module.WORDLIST_PATH, changed)
            with open(changed, 'a') as file:
                file.write('extra\n')
            load_words.cache_clear()
            try:
                with mock.patch.object(words_module, 'WORDLIST_PATH', changed), self.assertRaises(ValueError):
                    load_words()
            finally:
                load_words.cache_clear()


class TestKnownServers(unittest.TestCase):

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        environment = mock.patch.dict(os.environ, {DATA_DIR_ENV: folder.name})
        environment.start()
        self.addCleanup(environment.stop)

    def client(self, host: str, port: int, keys: dict[str, bytes]) -> Client:
        client = Client(host, port, 'P-256')
        client.server_fingerprint = server_fingerprint(keys)
        return client

    def test_new_then_known(self):
        keys = random_server_keys()
        self.assertEqual(self.client('chat.example.com', 6174, keys).server_identity(), 'new')
        self.client('chat.example.com', 6174, keys).trust_server()
        self.assertEqual(self.client('chat.example.com', 6174, keys).server_identity(), 'known')

    def test_different_keys_at_a_known_address(self):
        self.client('chat.example.com', 6174, random_server_keys()).trust_server()
        self.assertEqual(self.client('chat.example.com', 6174, random_server_keys()).server_identity(), 'changed')

    def test_each_address_is_remembered_separately(self):
        first, second = random_server_keys(), random_server_keys()
        self.client('one.example.com', 6174, first).trust_server()
        self.client('two.example.com', 7000, second).trust_server()
        self.assertEqual(self.client('one.example.com', 6174, first).server_identity(), 'known')
        self.assertEqual(self.client('two.example.com', 7000, second).server_identity(), 'known')
        self.assertEqual(self.client('one.example.com', 7000, first).server_identity(), 'new')  # different port

    def test_accepting_new_words_replaces_the_old_ones(self):
        old, new = random_server_keys(), random_server_keys()
        self.client('chat.example.com', 6174, old).trust_server()
        self.client('chat.example.com', 6174, new).trust_server()
        self.assertEqual(self.client('chat.example.com', 6174, new).server_identity(), 'known')
        self.assertEqual(self.client('chat.example.com', 6174, old).server_identity(), 'changed')


if __name__ == '__main__':
    unittest.main()
