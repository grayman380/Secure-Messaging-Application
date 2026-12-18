'''Sampling vectors from an XOF (Section 3.3). To match the test vectors, these must read exactly the
same bytes, in the same order, as the specification (and HQC's reference code) does.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet
from crypto.shake_stream import ShakeStream


def random_vector(stream: ShakeStream, params: ParameterSet) -> int:
    '''SampleVect: a uniformly random vector of n bits (params.n, the length of every vector: 17669 for
    HQC-1). Read ceil(n / 8) bytes (params.vector_bytes) and AND the last one with params.mask_n, which
    clears the bits from n upwards. Used for h.'''
    v = bytearray(stream.squeeze(params.vector_bytes))
    v[-1] &= params.mask_n

    return int.from_bytes(v, 'little')


def sample_support_1(stream: ShakeStream, params: ParameterSet, weight: int) -> list[int]:
    '''SampleSupport1: weight different positions below n, uniformly distributed, in the order they were
    chosen. Read 3 bytes at a time as a little-endian 24-bit number; reject it if it's at least
    params.rejection_threshold, otherwise take it mod n; reject it too if that position is already
    chosen. How many bytes it reads depends on what it rejects.'''
    support = [0] * weight
    candidate = 0
    i = 0

    while i < weight:
        # Sample next candidate position
        candidate = int.from_bytes(stream.squeeze(3), 'little')

        # Check of the candidate position is valid
        if candidate >= params.rejection_threshold:
            continue

        candidate %= params.n

        # Check if candidate position is available
        is_position_available = 1
        for j in range(i):
            if candidate == support[j]:
                is_position_available = 0
                break

        if is_position_available:
            support[i] = candidate
            i += 1

    return support



def sample_support_2(stream: ShakeStream, params: ParameterSet, weight: int) -> list[int]:
    '''SampleSupport2: weight different positions below n, without rejection, so it always reads the same
    4 * weight bytes (weight little-endian 32-bit numbers, all read first). Position i is
    i + (number_i * (n - i)) >> 32. Then, for i from weight - 1 down to 0, a position that equals any later
    one is replaced by i.'''
    support = [0] * weight

    rnd_bytes = stream.squeeze(4 * weight)
    for i in range(weight):
        # Computer rnd_bytes[i] mod (n - i) using Lemire sampling
        num = int.from_bytes(rnd_bytes[4*i : 4*(i+1)], 'little')
        support[i] = i + (num * (params.n - i) >> 32)

    for i in range(weight - 1, -1, -1):
        for j in range(i + 1, weight):
            if support[i] == support[j]:
                support[i] = i

    return support


def vector_from_support(support: list[int]) -> int:
    '''ComputeVectorFromSupport: the vector with a 1 at each of the positions in support (bit p of the int).'''
    v = 0

    for position in support:
        # The specification sets bit (position mod 8) of byte floor(position / 8): in the int, that's bit position
        v |= 1 << position

    return v


def fixed_weight_by_rejection(stream: ShakeStream, params: ParameterSet, weight: int) -> int:
    '''SampleFixedWeightVect$: a vector with exactly weight 1s, uniformly distributed: sample_support_1,
    then vector_from_support. Used for the secret key vectors y and x.'''
    support = sample_support_1(stream, params, weight)
    return vector_from_support(support)


def fixed_weight(stream: ShakeStream, params: ParameterSet, weight: int) -> int:
    '''SampleFixedWeightVect: a vector with exactly weight 1s, without rejection: sample_support_2, then
    vector_from_support. Used for r1, r2 and e when encrypting.'''
    support = sample_support_2(stream, params, weight)
    return vector_from_support(support)
