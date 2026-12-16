'''
Author: Ben Ross
Date: 18/11/21
Outline:
This file holds the class for all AES functionality.
One instance of this class belongs to one user, with
one key per class. Key can be updated if needed.'''

# Python Imports
import ctypes
import os
import secrets
import sys
from typing import Protocol, cast

# Global Variables
EXPANDED_KEY_SIZES = {16: 176, 24: 208, 32: 240}


class InvalidTag(Exception):
    '''Decrypting failed its authenticity check: the data was changed (tampered with, or damaged), or
    it was encrypted with a different key. Nothing of it can be trusted, so no plaintext is returned.'''

class InvalidKeyLength(Exception):
    '''An invalid key was passed. Key must 16, 24, or 32 bytes long.'''


type CharArray = ctypes.Array[ctypes.c_char]

class AesLibrary(Protocol):
    '''The functions in aes_algorithm.c that Python calls.'''

    def aesGCMEncrypt(self, key: bytes, plaintext: bytes, aad: bytes, iv: bytes,
                      key_length: int, plaintext_length: int, aad_length: int, iv_length: int,
                      ciphertext: CharArray, tag: CharArray, /) -> None: ...

    def aesGCMDecrypt(self, key: bytes, ciphertext: bytes, aad: bytes, iv: bytes,
                      given_tag: bytes, key_length: int, ciphertext_length: int, aad_length: int,
                      iv_length: int, plaintext: CharArray, generated_tag: CharArray, /) -> bool: ...


# Setup Ctypes. The C code is compiled into a shared library, which Windows calls a DLL
LIBRARY_NAME: str = 'aes_algorithm.dll' if sys.platform == 'win32' else 'aes_algorithm.so'
LIBRARY_PATH: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), LIBRARY_NAME)
try:
    _LIBRARY = ctypes.CDLL(LIBRARY_PATH)
except OSError as error:
    raise ImportError(f"Couldn't load the AES library {LIBRARY_PATH} ({error}). It has to be compiled for this "
                      'computer first: see the commands at the top of crypto/aes_algorithm.c.') from error

_LIBRARY.aesGCMEncrypt.argtypes = (
    ctypes.c_char_p,                # key
    ctypes.c_char_p,                # plaintext
    ctypes.c_char_p,                # aad
    ctypes.c_char_p,                # iv
    ctypes.c_size_t,                # key_length
    ctypes.c_size_t,                # plaintext_length
    ctypes.c_size_t,                # aad_length
    ctypes.c_size_t,                # iv_length
    ctypes.POINTER(ctypes.c_char),  # ciphertext
    ctypes.POINTER(ctypes.c_char),  # tag
)
_LIBRARY.aesGCMDecrypt.argtypes = (
    ctypes.c_char_p,                # key
    ctypes.c_char_p,                # ciphertext
    ctypes.c_char_p,                # aad
    ctypes.c_char_p,                # iv
    ctypes.c_char_p,                # given_tag
    ctypes.c_size_t,                # key_length
    ctypes.c_size_t,                # ciphertext_length
    ctypes.c_size_t,                # aad_lenth
    ctypes.c_size_t,                # iv_length
    ctypes.POINTER(ctypes.c_char),  # plaintext
    ctypes.POINTER(ctypes.c_char),  # generated_tag
)
_LIBRARY.aesGCMDecrypt.restype = ctypes.c_bool
AES = cast(AesLibrary, _LIBRARY)


####################################################################################################


def generate_new_aes_key(key_length: int = 256) -> bytes:
    '''Generates a crpytographically random sequence of bytes of length key_length'''
    if key_length not in [128, 192, 256]:
        raise InvalidKeyLength(f'Invalid Key Length. Need 128, 192, 256 bits, not {key_length}')
    return secrets.token_bytes(key_length // 8)


def seperate_tag_and_iv_from_ciphertext(ciphertext: bytes) -> tuple[bytes, bytes, bytes]:
    '''Returns the tag, iv and ciphertext from the ciphertext.'''
    tag_length = 16  # 128 bits
    tag = ciphertext[:tag_length]

    iv_size_length = 2  # 16 bits
    iv_size = int.from_bytes(ciphertext[tag_length:tag_length+iv_size_length])
    iv = ciphertext[tag_length+iv_size_length:tag_length+iv_size_length+iv_size]

    ciphertext = ciphertext[tag_length+iv_size_length+iv_size:]

    return tag, iv, ciphertext


def aes_encrypt(plaintext: bytes, key: bytes, aad: bytes = b'', iv: bytes = b'') -> bytes:
    '''Main function for encrpyting some plaintext.
    Returns GMAC || iv || ciphertext.
    len(GMAC) = 512 bits, len(iv) = 96 bits'''

    if len(key) not in [16, 24, 32]:
        raise InvalidKeyLength(f'Invalid Key Length. Need 16, 24, or 32 bytes, not {len(key)}')

    if not iv:  # If no IV is given, generate a random one
        iv = secrets.token_bytes(12)  # 96 bits

    c_ciphertext = ctypes.create_string_buffer(len(plaintext))
    c_tag = ctypes.create_string_buffer(16)

    AES.aesGCMEncrypt(key, plaintext, aad, iv, len(key), len(plaintext), len(aad), len(iv), c_ciphertext, c_tag)

    return c_tag.raw + int.to_bytes(len(iv), 2) + iv + c_ciphertext.raw


def aes_decrypt(input_data: bytes, key: bytes, aad: bytes = b'') -> bytes:
    '''Main function for decrypting some data. Raises InvalidTag if it was changed or the key is wrong.'''
    given_tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(input_data)

    c_plaintext = ctypes.create_string_buffer(len(ciphertext))
    c_generated_tag = ctypes.create_string_buffer(16)

    tags_match = AES.aesGCMDecrypt(key, ciphertext, aad, iv, given_tag, len(key), len(ciphertext),
                                   len(aad), len(iv), c_plaintext, c_generated_tag)

    if not tags_match:
        raise InvalidTag('Incorrect GMAC generated. Some bits flipped or wrong key was used.')

    return c_plaintext.raw
