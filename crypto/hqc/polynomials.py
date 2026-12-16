'''Vectors as polynomials over GF(2) mod X^n - 1 (Sections 3.2 and 3.4). A vector is an int whose bit i
is the coefficient of X^i (see __init__.py). Adding is XOR.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet


def multiply(a: int, b: int, params: ParameterSet) -> int:
    '''a * b mod X^n - 1, with coefficients mod 2 (Section 3.4). Since X^n = 1, a term X^(n + i) wraps
    round to X^i. In HQC one of the two always has only a few 1s (omega to omega_r of them): multiplying
    by each of those is a rotation, so XOR-ing the rotations together is quick.'''
    raise NotImplementedError('vector multiplication (HQC Section 3.4)')


def truncate(v: int, params: ParameterSet) -> int:
    '''Keep only the first n1 * n2 bits of v (Truncate, Section 3.2).'''
    raise NotImplementedError('Truncate (HQC Section 3.2)')


def to_bytes(v: int, size: int) -> bytes:
    '''A vector as size bytes, lowest bit first (v.to_bytes(size, 'little')).'''
    raise NotImplementedError('turning a vector into bytes')


def from_bytes(data: bytes, bits: int) -> int:
    '''A vector from bytes, lowest bit first, keeping only the first bits bits (the rest must be ignored).'''
    raise NotImplementedError('turning bytes into a vector')
