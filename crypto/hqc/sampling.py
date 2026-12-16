'''Sampling vectors from an XOF (Section 3.3). To match the test vectors, these must read exactly the
same bytes, in the same order, as the specification (and HQC's reference code) does.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet
from crypto.shake_stream import ShakeStream


def random_vector(stream: ShakeStream, params: ParameterSet) -> int:
    '''A uniformly random vector of n bits: read ceil(n / 8) bytes (lowest bit first) and clear the bits
    from n upwards. Used for h.'''
    raise NotImplementedError('sampling a random vector (HQC Section 3.3)')


def fixed_weight_by_rejection(stream: ShakeStream, params: ParameterSet, weight: int) -> int:
    '''SampleFixedWeightVect$ (Section 3.3): a vector with exactly weight 1s, uniformly distributed. Read
    3 bytes at a time as a little-endian 24-bit number; reject it if it's at least
    params.rejection_threshold, otherwise take it mod n; reject it too if that position is already
    chosen. Used for the secret key vectors y and x.'''
    raise NotImplementedError('SampleFixedWeightVect$ (HQC Section 3.3)')


def fixed_weight(stream: ShakeStream, params: ParameterSet, weight: int) -> int:
    '''SampleFixedWeightVect (Section 3.3): a vector with exactly weight 1s, without rejection, so it
    always reads the same number of bytes (4 * weight, as little-endian 32-bit numbers). Position i is
    i + (number * (n - i)) >> 32; then, from the second to last back to the first, a position that
    repeats a later one is replaced by i. Used for r1, r2 and e when encrypting.'''
    raise NotImplementedError('SampleFixedWeightVect (HQC Section 3.3)')
