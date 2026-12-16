'''The duplicated Reed-Muller code RM(1, 7): HQC's inner code (Section 3.5). Each Reed-Solomon symbol (a
byte) becomes a 128-bit RM(1, 7) codeword, repeated params.multiplicity times, so n2 bits. Decoding
adds up the copies and uses a fast Hadamard transform to find the closest codeword.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet


def encode_symbol(symbol: int) -> int:
    '''The 128-bit RM(1, 7) codeword for one byte, as an int (bit i is codeword bit i).'''
    raise NotImplementedError('Reed-Muller encoding (HQC Section 3.5)')


def encode(codeword: bytes, params: ParameterSet) -> int:
    '''A Reed-Solomon codeword (n1 bytes) as n1 * n2 bits: byte i becomes bits i * n2 to (i + 1) * n2 - 1,
    its 128-bit codeword repeated params.multiplicity times.'''
    raise NotImplementedError('duplicated Reed-Muller encoding (HQC Section 3.5)')


def decode(v: int, params: ParameterSet) -> bytes:
    '''The n1 bytes closest to the n1 * n2 noisy bits v, one byte per block of n2 bits.'''
    raise NotImplementedError('duplicated Reed-Muller decoding (HQC Section 3.5)')
