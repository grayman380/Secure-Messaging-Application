'''Arithmetic in GF(2^8), the field Reed-Solomon works in (Section 3.5). Elements are bytes (ints 0 to
255). Adding is XOR; multiplying is polynomial multiplication mod parameters.GF_POLYNOMIAL. Tables of
powers and logarithms of the field's primitive element (the specification says which element) make
multiplying and inverting quick: work them out once.'''


def multiply(a: int, b: int) -> int:
    '''a * b in GF(2^8).'''
    raise NotImplementedError('multiplying in GF(2^8) (HQC Section 3.5)')


def inverse(a: int) -> int:
    '''The element that multiplies with a to give 1. a must not be 0.'''
    raise NotImplementedError('inverting in GF(2^8) (HQC Section 3.5)')


def power(a: int, exponent: int) -> int:
    '''a to the power exponent in GF(2^8).'''
    raise NotImplementedError('powers in GF(2^8) (HQC Section 3.5)')
