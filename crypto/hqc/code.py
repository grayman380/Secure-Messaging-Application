'''The concatenated code (Section 3.5): Reed-Solomon on the outside, duplicated Reed-Muller inside.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet


def encode(message: bytes, params: ParameterSet) -> int:
    '''k bytes to n1 * n2 bits: Reed-Solomon encode, then Reed-Muller encode.'''
    raise NotImplementedError('concatenated encoding (HQC Section 3.5)')


def decode(v: int, params: ParameterSet) -> bytes:
    '''n1 * n2 noisy bits back to k bytes: Reed-Muller decode, then Reed-Solomon decode.'''
    raise NotImplementedError('concatenated decoding (HQC Section 3.5)')
