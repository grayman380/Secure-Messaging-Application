'''Turning polynomials into bytes and back, and compressing coefficients (FIPS 203, Section 4.2.1).'''

from fractions import Fraction

from crypto.ml_kem.parameters import Q
from crypto.ml_kem.polynomials import NttPolynomial, Polynomial, _Polynomial


def bits_to_bytes(bits: list[int]) -> bytes:
    '''Algorithm 3, BitsToBytes: 8 * n bits to n bytes. Bit 0 is the lowest bit of byte 0 (little-endian).'''
    l = len(bits) // 8
    B = bytearray(l)

    for i in range(8*l):
        B[i // 8] = B[i // 8] + bits[i] * pow(2, i % 8)

    return bytes(B)


def bytes_to_bits(data: bytes) -> list[int]:
    '''Algorithm 4, BytesToBits: the inverse of bits_to_bytes.'''
    l = len(data)
    C = bytearray(data)
    b = [0] * (8*l)  # output

    for i in range(l):
        for j in range(8):
            b[8*i + j] = C[i] % 2
            C[i] = C[i] // 2

    return b


def compress(x: int, d: int) -> int:
    '''Compress_d(x), equation 4.7: x in range(Q) to d bits, round(2^d / Q * x) mod 2^d. Round halves up,
    and use integers only (no floats): the rounding has to be exact.
    
    Implementation: Add 1/2 (as Fraction object) to the value, then make int, dropping the decimal. This
    is to round up from half.
    E.g. 1.2 -> 1.7 -> 1
         1.5 -> 2.0 -> 2
         1.7 -> 2.2 -> 2.'''
    return int(Fraction(2**d * x, Q) + Fraction(1, 2)) % 2**d


def decompress(y: int, d: int) -> int:
    '''Decompress_d(y), equation 4.8: d bits back to range(Q), round(Q / 2^d * y). Integers only.
    
    Same implementation trick as compress.'''
    return int(Fraction(Q * y, 2**d) + Fraction(1, 2))


def byte_encode(f: _Polynomial, d: int) -> bytes:
    '''Algorithm 5, ByteEncode_d: 256 integers of d bits each (1 <= d <= 12) to 32 * d bytes.'''
    assert 1 <= d <= 12
    b = [0] * 256*d

    for i in range(256):
        a = f[i]

        for j in range(d):
            b[i*d + j] = a % 2
            a = (a - b[i*d + j]) // 2  # a - b[i*d + j] is always even. // is to stop .0 floating points.

    return bits_to_bytes(b)


def byte_decode(data: bytes, d: int, ntt=False) -> Polynomial | NttPolynomial:
    '''Algorithm 6, ByteDecode_d: 32 * d bytes to 256 integers. For d = 12 each integer is reduced mod Q,
    so a value of Q or more becomes a different (smaller) one: that's what the encapsulation key check
    (kem.check_encapsulation_key) looks for.'''
    assert 1 <= d <= 12
    m = 2**d if d < 12 else Q
    F = [0] * 256

    b = bytes_to_bits(data)
    for i in range(256):
        F[i] = sum((b[i*d + j] * 2**j) for j in range(d)) % m

    return NttPolynomial(F) if ntt else Polynomial(F)
