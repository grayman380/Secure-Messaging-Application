'''Server words: a few ordinary words that identify a server, so people can check they've reached
the server they meant to, and not someone pretending to be it.

Anyone can run a server, so there's no single key the app could have built in. Instead, whoever
runs a server shares its words with the people who use it, by any channel they trust (in person,
a message, a website). When the app connects, it works the words out for itself from the keys
the server proved it holds during the handshake, and shows them so the user can compare.

The words are worked out, never sent: a server that just sent its words could be copied by
anyone who had connected to it, or by an impersonator passing them on from the real server.
These words come from the server's public identity keys, and the handshake only succeeds if the
server signs with the matching private key, which an impersonator doesn't have.

The server has one identity key per curve, and the words come from all of them together, so a
server has the same words whichever curve a client uses.

WORD_COUNT words of 11 bits each give 66 bits: to get a server with someone else's words, an
attacker would have to generate around 2^66 keys.

The same list makes up users' unique IDs (see Protocol.UID_WORD_COUNT).

The word list is the BIP-39 English list (MIT licensed, from https://github.com/bitcoin/bips):
2048 common words, whose first four letters are all different. It must never change, or every
server's words would change with it, so its checksum is checked when it's loaded.'''

# Python Imports
import hashlib
import os
from functools import cache

# Global Variables
WORDLIST_PATH: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wordlist.txt')
WORDLIST_SHA256: str = '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda'
WORD_COUNT: int = 6
BITS_PER_WORD: int = 11  # 2 ** 11 == 2048 words
FINGERPRINT_LABEL: bytes = b'secure-messenger server words v1'


@cache
def load_words() -> tuple[str, ...]:
    with open(WORDLIST_PATH, 'rb') as file:
        data: bytes = file.read()
    if hashlib.sha256(data).hexdigest() != WORDLIST_SHA256:
        raise ValueError(f'{WORDLIST_PATH} has been changed. It has to be the original BIP-39 English list, '
                         "or every server's words would be different.")
    words: tuple[str, ...] = tuple(data.decode('ascii').split())
    assert len(words) == 2 ** BITS_PER_WORD
    return words


@cache
def word_set() -> frozenset[str]:
    '''The words, for quick lookups.'''
    return frozenset(load_words())


def server_fingerprint(public_keys: dict[str, bytes]) -> bytes:
    '''A SHA-256 fingerprint of a server's public identity keys: {curve name: compressed point}, one
    for each curve, as in a ServerHello. A point has only one compressed form, and each curve's are
    a fixed length, so the same keys always give the same fingerprint.'''
    digest = hashlib.sha256(FINGERPRINT_LABEL)
    for curve_name in sorted(public_keys):
        name: bytes = curve_name.encode('ascii')
        digest.update(len(name).to_bytes(1, 'big') + name + public_keys[curve_name])
    return digest.digest()


def words_from_fingerprint(fingerprint: bytes) -> list[str]:
    '''The first WORD_COUNT * BITS_PER_WORD bits of the fingerprint, as words.'''
    words: tuple[str, ...] = load_words()
    bits: int = int.from_bytes(fingerprint, 'big') >> (len(fingerprint) * 8 - WORD_COUNT * BITS_PER_WORD)
    return [words[(bits >> (BITS_PER_WORD * (WORD_COUNT - 1 - i))) & (2 ** BITS_PER_WORD - 1)]
            for i in range(WORD_COUNT)]


def server_words(public_keys: dict[str, bytes]) -> list[str]:
    '''The words for a server with these public identity keys, {curve name: compressed point}.'''
    return words_from_fingerprint(server_fingerprint(public_keys))
