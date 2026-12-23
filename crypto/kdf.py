'''Key derivation for PQXDH and the Double Ratchet, as their specifications recommend:
HKDF (RFC 5869) and HMAC, both with SHA-512.

    https://signal.org/docs/specifications/pqxdh/      section 2.2 (KDF) and 3.3
    https://signal.org/docs/specifications/doubleratchet/   section 5.2 (KDF_RK, KDF_CK)

The info strings name the application, the curve, the hash and (for PQXDH) the KEM, as the PQXDH spec
asks, so a secret made with one set of parameters can't stand in for one made with another.'''

# Python Imports
import hashlib
import hmac

# Global Variables
HASH_NAME: str = 'sha512'
HASH_LENGTH: int = 64  # bytes
APP_INFO: str = 'SecureMessenger'

# PQXDH's F, a run of 0xFF bytes put in front of the KDF input. The spec gives its length for the two curves
# it covers (the length of their Ed25519 and Ed448 keys); any other curve uses its field size in bytes
PQXDH_F_LENGTHS: dict[str, int] = {'X25519': 32, 'X448': 57}


def hkdf_extract(salt: bytes, ikm: bytes, hash_name: str = HASH_NAME) -> bytes:
    '''RFC 5869 section 2.2: PRK = HMAC-Hash(salt, IKM). An empty salt means HashLen zero bytes.'''
    return hmac.digest(salt or bytes(hashlib.new(hash_name).digest_size), ikm, hash_name)


def hkdf_expand(prk: bytes, info: bytes, length: int, hash_name: str = HASH_NAME) -> bytes:
    '''RFC 5869 section 2.3: T(i) = HMAC-Hash(PRK, T(i-1) | info | i), and OKM is the first length
    bytes of T(1) | T(2) | ...'''
    hash_length: int = hashlib.new(hash_name).digest_size
    if not 0 < length <= 255 * hash_length:
        raise ValueError(f'HKDF can make 1 to {255 * hash_length} bytes, not {length}')
    okm, block = b'', b''
    for counter in range(1, -(-length // hash_length) + 1):
        block = hmac.digest(prk, block + info + bytes([counter]), hash_name)
        okm += block
    return okm[:length]


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int, hash_name: str = HASH_NAME) -> bytes:
    '''HKDF (RFC 5869): extract, then expand. SHA-512 unless another hash is named (for the RFC's
    test vectors, which use SHA-256).'''
    return hkdf_expand(hkdf_extract(salt, ikm, hash_name), info, length, hash_name)


def pqxdh_info(curve_name: str, kem_name: str) -> bytes:
    '''PQXDH's info string, e.g. b'SecureMessenger_P-521_SHA-512_ML-KEM-1024+HQC-5'.'''
    return f'{APP_INFO}_{curve_name}_SHA-512_{kem_name}'.encode()


def pqxdh_f(curve_name: str, field_size: int) -> bytes:
    '''PQXDH's F for this curve (see PQXDH_F_LENGTHS).'''
    return b'\xff' * PQXDH_F_LENGTHS.get(curve_name, field_size)


def pqxdh_kdf(curve_name: str, field_size: int, kem_name: str, km: bytes) -> bytes:
    '''PQXDH section 2.2: KDF(KM) = HKDF(salt = HashLen zero bytes, IKM = F || KM, info, 32 bytes).'''
    return hkdf(bytes(HASH_LENGTH), pqxdh_f(curve_name, field_size) + km, pqxdh_info(curve_name, kem_name), 32)


def ratchet_info(curve_name: str) -> bytes:
    '''The Double Ratchet's KDF_RK info string, e.g. b'SecureMessenger_P-521_SHA-512_DoubleRatchet'.'''
    return f'{APP_INFO}_{curve_name}_SHA-512_DoubleRatchet'.encode()


def kdf_rk(root_key: bytes, dh_out: bytes, info: bytes) -> tuple[bytes, bytes]:
    '''Double Ratchet section 5.2: HKDF with the root key as salt and the DH output as input key
    material. Returns (32-byte root key, 32-byte chain key).'''
    output: bytes = hkdf(root_key, dh_out, info, 64)
    return output[:32], output[32:]


def kdf_ck(chain_key: bytes) -> tuple[bytes, bytes]:
    '''Double Ratchet section 5.2: HMAC keyed with the chain key, with 0x01 as input for the message
    key and 0x02 for the next chain key. Returns (32-byte chain key, 32-byte message key): HMAC-SHA-512's
    output is cut to the 32 bytes the spec gives, keeping its leftmost bytes (RFC 2104 section 5).'''
    message_key: bytes = hmac.digest(chain_key, b'\x01', HASH_NAME)[:32]
    next_chain_key: bytes = hmac.digest(chain_key, b'\x02', HASH_NAME)[:32]
    return next_chain_key, message_key
