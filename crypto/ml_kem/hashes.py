'''The hash functions ML-KEM is built from (FIPS 203, Section 4.1), all from SHA-3 (FIPS 202).
hashlib has SHA3-256, SHA3-512, SHAKE128 and SHAKE256; crypto/shake_stream.py reads SHAKE output a
few bytes at a time, which the XOF needs.'''

# Local Imports
from hashlib import sha3_256, sha3_512

from crypto.shake_stream import ShakeStream


def prf(eta: int, s: bytes, b: int) -> bytes:
    '''PRF_eta(s, b), equation 4.3: SHAKE256 of the 32-byte seed s followed by the single byte b,
    64 * eta bytes long.'''
    return ShakeStream('shake_256', s + b.to_bytes()).squeeze(eta * 64)


def h(s: bytes) -> bytes:
    '''H(s), equation 4.4: SHA3-256 of s (32 bytes).'''
    return sha3_256(s).digest()


def j(s: bytes) -> bytes:
    '''J(s), equation 4.4: SHAKE256 of s, 32 bytes long.'''
    return ShakeStream('shake_256', s).squeeze(32)


def g(c: bytes) -> tuple[bytes, bytes]:
    '''G(c), equation 4.5: SHA3-512 of c, split into two 32-byte halves (a, b).'''
    digest = sha3_512(c).digest()
    return digest[:32], digest[32:]


def xof(rho: bytes, column: int, row: int) -> ShakeStream:
    '''The XOF that SampleNTT reads from (Section 4.1): SHAKE128 of the 32-byte seed rho followed by the
    bytes column then row. K-PKE makes matrix entry A[i, j] (row i, column j) from rho || j || i, so the
    column comes first. Return ShakeStream('shake_128', ...), so SampleNTT can read 3 bytes at a time.'''
    return ShakeStream('shake_128', rho + column.to_bytes() + row.to_bytes())
