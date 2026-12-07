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

# Global Variables
EXPANDED_KEY_SIZES = {16: 176, 24: 208, 32: 240}


class InvalidTag(Exception):
    '''Decrypting failed its authenticity check: the data was changed (tampered with, or damaged), or
    it was encrypted with a different key. Nothing of it can be trusted, so no plaintext is returned.'''

# Setup Ctypes. The C code is compiled into a shared library, which Windows calls a DLL
LIBRARY_NAME: str = 'aes_algorithm.dll' if sys.platform == 'win32' else 'aes_algorithm.so'
LIBRARY_PATH: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), LIBRARY_NAME)
try:
    AES = ctypes.CDLL(LIBRARY_PATH)
except OSError as error:
    raise ImportError(f"Couldn't load the AES library {LIBRARY_PATH} ({error}). It has to be compiled for this "
                      'computer first: see the commands at the top of crypto/aes_algorithm.c.') from error
AES.aesGCMEncrypt.argtypes = (
    [ctypes.POINTER(ctypes.c_char)] * 4 +
    [ctypes.c_int, ctypes.c_long, ctypes.c_int, ctypes.c_int] +
    [ctypes.POINTER(ctypes.c_char)] * 2
)
AES.aesGCMDecrypt.argtypes = (
    [ctypes.POINTER(ctypes.c_char)] * 5 +
    [ctypes.c_int, ctypes.c_long, ctypes.c_int, ctypes.c_int] +
    [ctypes.POINTER(ctypes.c_char)] * 2
)
AES.aesGCMDecrypt.restype = ctypes.c_bool


def to_c_array(data: bytes):
    '''Copies data into a C char array in one go (unpacking it byte by byte is very slow for big data).'''
    return (ctypes.c_char * len(data)).from_buffer_copy(data)


def initialise_ctypes_arrays(key: bytes, data: bytes, iv: bytes, aad: bytes):
    return (
        to_c_array(key),
        to_c_array(data),
        to_c_array(aad),
        to_c_array(iv),
        (ctypes.c_char * len(data))(),
        (ctypes.c_char * 16)()
    )


def split_bytes_into_blocks(data: bytes, block_size: int = 16) -> list[bytes]:
    '''Splits the data into block_size byte blocks.'''
    return [data[i:i+block_size] for i in range(0, len(data), block_size)]

####################################################################################################


def generate_new_aes_key(key_length: int = 256) -> bytes:
    '''Generates a crpytographically random sequence of bytes of length key_length'''
    if key_length not in [128, 192, 256]:
        raise ValueError(f'Invalid key size: {key_length} bits (it must be 128, 192 or 256)')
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
        raise ValueError(f'Invalid key size: {len(key)} bytes (it must be 16, 24 or 32)')

    if not iv:  # If no IV is given, generate a random one
        iv: bytes = secrets.token_bytes(12)  # 96 bits

    c_key, c_plaintext, c_aad, c_iv, c_ciphertext, c_tag = initialise_ctypes_arrays(key, plaintext, iv, aad)
    AES.aesGCMEncrypt(c_key, c_plaintext, c_aad, c_iv, len(key), len(plaintext), len(aad), len(iv), c_ciphertext, c_tag)

    return c_tag.raw + int.to_bytes(len(iv), 2) + iv + c_ciphertext.raw


def aes_decrypt(input_data: bytes, key: bytes, aad: bytes = b'') -> bytes:
    '''Main function for decrypting some data. Raises InvalidTag if it was changed or the key is wrong.'''
    given_tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(input_data)

    c_key, c_ciphertext, c_aad, c_iv, c_plaintext, c_generated_tag = initialise_ctypes_arrays(key, ciphertext, iv, aad)
    c_given_tag = to_c_array(given_tag)
    tags_match = AES.aesGCMDecrypt(c_key, c_ciphertext, c_aad, c_iv, c_given_tag, len(key), len(ciphertext),
                                   len(aad), len(iv), c_plaintext, c_generated_tag)

    if not tags_match:
        raise InvalidTag('Incorrect GMAC generated. Some bits flipped or wrong key was used.')

    return c_plaintext.raw


if __name__ == '__main__':
    import os
    os.system('clear')
