'''Arithmetic in GF(2^8), the field Reed-Solomon works in (Section 3.5). Elements are bytes (ints 0 to
255). Adding is XOR; multiplying is polynomial multiplication mod parameters.GF_POLYNOMIAL. Tables of
powers and logarithms of the field's primitive element (the specification says which element) make
multiplying and inverting quick: work them out once.'''

# Local Imports
from crypto.hqc.parameters import ALPHA, GF_POLYNOMIAL


def _build_tables(poly: int = GF_POLYNOMIAL, generator: int = ALPHA):
    """Build 512-entry EXP (antilog) and 256-entry LOG tables for GF(2^8)."""
    exp_table = [0] * 512
    log_table = [0] * 256

    x = 1
    for i in range(255):
        exp_table[i] = x
        exp_table[i + 255] = x  # Duplicate cycle so a*b doesn't need '% 255'
        log_table[x] = i

        # Multiply x by generator in GF(2^8)
        p = 0
        a, b = x, generator
        for _ in range(8):
            if b & 1:
                p ^= a
            hi_bit = a & 0x80
            a = (a << 1) & 0xFF
            if hi_bit:
                a ^= poly & 0xFF
            b >>= 1
        x = p

    return tuple(exp_table), tuple(log_table)


EXP, LOG = _build_tables()


def multiply(a: int, b: int) -> int:
    '''a * b in GF(2^8).'''
    if not a or not b:
        return 0

    return EXP[LOG[a] + LOG[b]]


def inverse(a: int) -> int:
    '''The element that multiplies with a to give 1. a must not be 0.'''
    return EXP[255 - LOG[a]]


def power(a: int, exponent: int) -> int:
    '''a to the power exponent in GF(2^8).'''
    return EXP[(LOG[a] * exponent) % 255]
