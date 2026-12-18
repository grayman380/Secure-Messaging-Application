'''HQC's XOF and hash functions (Section 3.1), all from SHA-3. Each hash ends its input with a different
"domain" byte (G 0, H 1, I 2, J 3), so the same input never gives the same output in two places.'''

# Python Imports
from hashlib import sha3_256, sha3_512

# Local Imports
from crypto.shake_stream import ShakeStream

G_DOMAIN_SEPERATOR = 0x00.to_bytes()
H_DOMAIN_SEPERATOR = 0x01.to_bytes()
I_DOMAIN_SEPERATOR = 0x02.to_bytes()
J_DOMAIN_SEPERATOR = 0x03.to_bytes()


def xof(seed: bytes, domain: int | None = None) -> ShakeStream:
    '''SHAKE256 of seed, followed by the single byte domain if one is given. Return
    ShakeStream('shake_256', ...). The samplers read from it; the KEM uses domain = k (the parameter set's
    k) when expanding seed_KEM.'''
    return ShakeStream('shake_256', seed + domain.to_bytes() if domain is not None else seed)


def hash_g(hash_ek: bytes, m: bytes, salt: bytes) -> tuple[bytes, bytes]:
    '''G: SHA3-512 of H(ek) || m || salt || the byte 0, split into (K, theta), 32 bytes each.'''
    hash = sha3_512(hash_ek + m + salt + G_DOMAIN_SEPERATOR).digest()
    return hash[:32], hash[32:]


def hash_i(seed: bytes) -> tuple[bytes, bytes]:
    '''I: SHA3-512 of seed_PKE || the byte 2, split into (seed_dk, seed_ek), 32 bytes each.'''
    hash = sha3_512(seed + I_DOMAIN_SEPERATOR).digest()
    return hash[:32], hash[32:]


def hash_h(ek: bytes) -> bytes:
    '''H: SHA3-256 of the whole encapsulation key || the byte 1.'''
    return sha3_256(ek + H_DOMAIN_SEPERATOR).digest()


def hash_j(hash_ek: bytes, sigma: bytes, u: bytes, v: bytes, salt: bytes) -> bytes:
    '''J: SHA3-256 of H(ek) || sigma || u || v || salt || the byte 3, where u and v are the ciphertext's
    vectors as bytes. Decapsulation returns this "rejection key" when a ciphertext doesn't check out.'''
    return sha3_256(hash_ek + sigma + u + v + salt + J_DOMAIN_SEPERATOR).digest()
