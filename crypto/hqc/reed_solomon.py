'''The Reed-Solomon code: HQC's outer code (Section 3.5). A message of k bytes becomes a codeword of n1
bytes that can still be decoded with up to delta of them wrong. The codeword is systematic: the
n1 - k parity bytes come first, then the k message bytes unchanged.

Decoding is in steps, each tested on its own against the HQC team's Reed-Solomon vectors:
syndromes, then the error locator polynomial, then where the errors are, then their values.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet


def generator_polynomial(params: ParameterSet) -> list[int]:
    '''The code's generator polynomial, the product of (x - alpha^i) for i from 1 to 2 * delta, as its
    2 * delta + 1 coefficients, lowest degree first.'''
    raise NotImplementedError('the Reed-Solomon generator polynomial (HQC Section 3.5)')


def encode(message: bytes, params: ParameterSet) -> bytes:
    '''Encodes k bytes as n1: parity (message * x^(n1 - k) mod the generator polynomial), then the message.'''
    raise NotImplementedError('Reed-Solomon encoding (HQC Section 3.5)')


def syndromes(codeword: bytes, params: ParameterSet) -> list[int]:
    '''The 2 * delta syndromes: the received codeword, as a polynomial, evaluated at alpha^1 ... alpha^(2 delta).
    All zero means no errors.'''
    raise NotImplementedError('Reed-Solomon syndromes (HQC Section 3.5)')


def error_locator(syndromes: list[int], params: ParameterSet) -> list[int]:
    '''The error locator polynomial sigma, by Berlekamp's algorithm as the specification gives it, as
    delta + 1 coefficients, lowest degree first (sigma[0] is 1; unused higher ones are 0).'''
    raise NotImplementedError('the Reed-Solomon error locator polynomial (HQC Section 3.5)')


def error_positions(sigma: list[int], params: ParameterSet) -> list[int]:
    '''For each of the k message bytes, 1 if it's wrong and 0 if not: message byte i (codeword position
    n1 - k + i) is wrong if sigma has a root at alpha^-(n1 - k + i). Only the message bytes matter, so
    errors in the parity bytes aren't looked for.'''
    raise NotImplementedError('finding Reed-Solomon error positions (HQC Section 3.5)')


def decode(codeword: bytes, params: ParameterSet) -> bytes:
    '''The k message bytes from a codeword with up to delta wrong bytes: the steps above, then the error
    values (by Forney's formula, or as the specification does it), XOR-ed into the message bytes.'''
    raise NotImplementedError('Reed-Solomon decoding (HQC Section 3.5)')
