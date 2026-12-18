'''The concatenated code (Section 3.5): Reed-Solomon on the outside, duplicated Reed-Muller inside.'''

# Local Imports
from crypto.hqc import reed_muller, reed_solomon
from crypto.hqc.parameters import ParameterSet


def encode(message: bytes, params: ParameterSet) -> int:
    '''C.Encode: k bytes to n1 * n2 bits, as a vector (an int): Reed-Solomon encode, then Reed-Muller
    encode, then int.from_bytes(..., 'little').'''
    return int.from_bytes(reed_muller.encode(reed_solomon.encode(message, params), params), 'little')


def decode(v: int, params: ParameterSet) -> bytes:
    '''C.Decode: n1 * n2 noisy bits (an int) back to k bytes: v.to_bytes(n1 * n2 // 8, 'little'), then
    Reed-Muller decode, then Reed-Solomon decode.'''
    word = v.to_bytes(params.n1n2 // 8, 'little')
    return reed_solomon.decode(reed_muller.decode(word, params), params)
