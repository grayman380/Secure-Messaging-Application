'''Vectors as polynomials over GF(2) mod X^n - 1 (Sections 3.2 and 3.4). A vector is an int whose bit i
is the coefficient of X^i (see __init__.py). Adding is XOR.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet

WORD_BITS: int = 64  # Karatsuba works on 64-bit computer words (Section 3.4)


def mult64(a: int, b: int) -> int:
    '''Mult64: a * b for two 64-bit words, as polynomials over GF(2) (bit i is the coefficient of X^i), so
    the result has up to 127 bits. This is long multiplication with XOR in place of addition: "carry-less"
    multiplication, which processors do in one instruction (pclmul). Python has none, so it's done 4 bits
    of b at a time: a table holds a times each of the 16 possible 4-bit values, and each group of 4 bits
    picks one entry, shifted into place. That's about 2.7 times faster than going a bit at a time.

    The cost: which table entry is read depends on bits of b, which can be secret (y when decrypting), and
    in principle that can leak through the processor's cache timing. Pure Python isn't constant-time
    anyway, so this was judged worth it.'''
    # table[j] = a * j: the powers of 2 are shifts of a; every other j is the XOR of two smaller entries
    table = [0] * 16
    table[1], table[2], table[4], table[8] = a, a << 1, a << 2, a << 3
    for j in (3, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15):
        lowest = j & -j
        table[j] = table[lowest] ^ table[j ^ lowest]

    result = 0
    for i in range(0, WORD_BITS, 4):
        result ^= table[(b >> i) & 0xF] << i
    return result


def karatsuba(a: int, b: int, t: int) -> int:
    '''Karatsuba (Section 3.4): a * b over GF(2) for polynomials of t words each (t a power of 2), with no
    reduction. Each half is t / 2 words: three half-size products (instead of four) give the whole one.'''
    if t == 1:
        return mult64(a, b)

    # Split in two halves of t / 2 words: A = A0 + x^(64t/2) A1, B = B0 + x^(64t/2) B1
    half = WORD_BITS * t // 2
    mask = (1 << half) - 1
    a0, a1 = a & mask, a >> half
    b0, b1 = b & mask, b >> half

    # Recursive multiplication
    r0 = karatsuba(a0, b0, t // 2)
    r1 = karatsuba(a1, b1, t // 2)
    r2 = karatsuba(a0 ^ a1, b0 ^ b1, t // 2)

    # Reconstruction: R = R0 + (R0 + R1 + R2) X^(64t/2) + R1 X^(64t)
    return r0 ^ ((r0 ^ r1 ^ r2) << half) ^ (r1 << (2 * half))


def multiply(a: int, b: int, params: ParameterSet) -> int:
    '''a * b mod X^n - 1, with coefficients mod 2 (Section 3.4). Following the specification, this doesn't
    take advantage of one of them having only a few 1s: that would make the time depend on where a
    secret's 1s are. Karatsuba multiplies them as polynomials of t words, where t is the smallest power of
    2 with at least ceil(n / 64) words. Then, since X^n = 1, the terms from X^n upwards wrap round: the
    top part is XOR-ed onto the bottom.'''
    t = 1
    while t * WORD_BITS < params.n:
        t *= 2

    product = karatsuba(a, b, t)
    return (product ^ (product >> params.n)) & ((1 << params.n) - 1)


def truncate(v: int, params: ParameterSet) -> int:
    '''Keep only the first n1 * n2 bits of v (Truncate, Section 3.2).'''
    return v & ((1 << params.n1n2) - 1)


def to_bytes(v: int, size: int) -> bytes:
    '''A vector as size bytes, lowest bit first (v.to_bytes(size, 'little')).'''
    return v.to_bytes(size, 'little')


def from_bytes(data: bytes, bits: int) -> int:
    '''A vector from bytes, lowest bit first, keeping only the first bits bits (the rest must be ignored).'''
    return int.from_bytes(data, 'little') & ((1 << bits) - 1)
