'''The duplicated Reed-Muller code RM(1, 7): HQC's inner code (Section 3.5.3). Each Reed-Solomon symbol (a
byte) becomes a 128-bit (16-byte) RM(1, 7) codeword, repeated params.multiplicity times, so n2 bits.
Decoding adds up the copies and uses a fast Hadamard transform to find the closest codeword.

Bit order: the specification works on bytes, and inside each byte it reads bits from the top, so
position 8 * j + k of a codeword is bit 7 - k of byte j (ByteToBit(byte, 7 - k)). The test vectors only
decode with that order. encode and decode work on bytes, as the specification does; code.py turns them
into and out of the int vectors the rest of HQC uses (int.from_bytes(word, 'little') and
v.to_bytes(n1 * n2 // 8, 'little')).'''

# Local Imports
from crypto.hqc.parameters import (
    HADAMARD_REGISTER_SIZE,
    HADAMARD_STAGES,
    REED_MULLER_LENGTH,
    ParameterSet,
)

# The generator matrix: 8 rows of 16 bytes, one after another (row i is RM_GENERATOR_MATRIX[16 * i : 16 * i + 16])
RM_GENERATOR_MATRIX = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF,
    0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
    0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
]

n3 = 128
k3 = 8
d3 = 64


def _byte_to_bit(byte: int, index: int) -> int:
    '''index in [0, 7]. Returns 0 or 1.'''
    return (byte >> index) & 1


def encode_symbol(symbol: int) -> bytes:
    '''RM.Encode: the 16-byte RM(1, 7) codeword for one byte. Row i of the generator matrix is XOR-ed in
    when bit 7 - i of symbol is 1 (so the top bit picks row 0).'''
    codeword = bytearray(n3 // 8)

    for i in range(k3):
        if _byte_to_bit(symbol, 7 - i):
            for j in range(n3 // 8):
                codeword[j] ^= RM_GENERATOR_MATRIX[16*i + j]

    return bytes(codeword)


def encode(message: bytes, params: ParameterSet) -> bytes:
    '''dRM.Encode: a Reed-Solomon codeword (n1 bytes) as n1 * n2 / 8 bytes. Byte i becomes bytes
    i * n2 / 8 to (i + 1) * n2 / 8: its 16-byte codeword, repeated params.multiplicity times.
    (params.n2 is in bits; the specification's n2 is in bytes.)'''
    codeword = [0] * (params.n1 * params.n2//8)
    rm_multiplicity = params.n2 // REED_MULLER_LENGTH

    for i in range(params.n1):
        # Encode message one byte at a time.
        pos = i * (16 * rm_multiplicity)
        codeword[pos : pos + 16] = encode_symbol(message[i])

        # Duplicate encoding rm_multiplicity times
        for j in range(1, rm_multiplicity):
            codeword[pos + 16*j : pos + 16*j + 16] = codeword[pos : pos + 16]

    return bytes(codeword)


def expand_and_sum(block: bytes, params: ParameterSet) -> list[int]:
    '''dRM.Decode.ExpandAndSum: one byte's n2 / 8 bytes (params.multiplicity copies of 16 bytes) as 128
    counts, count 8 * j + k being how many of the copies have a 1 at bit 7 - k of their byte j. Each
    count is from 0 to params.multiplicity.'''
    bit_sums = [0] * n3  # an int, represented in binary
    rm_multiplicity = params.n2 // REED_MULLER_LENGTH

    for i in range(rm_multiplicity):
        for j in range(n3 // 8):
            for k in range(k3):
                bit_sums[8 * j + k] += _byte_to_bit(block[i * n3//8 + j], 7 - k)

    return bit_sums


def hadamard(bit_sums: list[int], params: ParameterSet) -> list[int]:
    '''dRM.Decode.Hadamard: the fast Hadamard transform of the 128 counts, in HADAMARD_STAGES stages. Each
    stage turns pairs (a, b) = (values[2j], values[2j + 1]) into a + b at j and a - b at
    j + HADAMARD_REGISTER_SIZE; the input and output lists swap between stages. Afterwards coefficient 0
    has HADAMARD_REGISTER_SIZE * params.multiplicity taken off it, because the counts are of 0s and 1s
    where the transform expects -1s and 1s. Don't change bit_sums: work on a copy.'''
    bit_sums_copy = bit_sums[:]
    hadamard_coeffs = [0] * n3  # an int, represented in binary
    a, b, = 0 ,0
    rm_multiplicity = params.n2 // REED_MULLER_LENGTH

    # Compute Hadamard transform
    for i in range(HADAMARD_STAGES):
        for j in range(HADAMARD_REGISTER_SIZE):
            a = bit_sums_copy[2 * j]
            b = bit_sums_copy[2 * j + 1]
            hadamard_coeffs[j] = a + b
            hadamard_coeffs[j + HADAMARD_REGISTER_SIZE] = a - b

        if i != HADAMARD_STAGES - 1:
            hadamard_coeffs, bit_sums_copy = bit_sums_copy[:], hadamard_coeffs[:]

    # Correct first coefficient
    hadamard_coeffs[0] = hadamard_coeffs[0] - (HADAMARD_REGISTER_SIZE * rm_multiplicity)

    return hadamard_coeffs


def find_peaks(hadamard_coeffs: list[int]) -> int:
    '''dRM.Decode.FindPeaks: the decoded byte. It's the position i (0 to 127) of the coefficient with the
    largest absolute value (the first such position, if there's a tie), plus 0x80 if that coefficient is
    positive.'''
    decoded_byte = 0x00
    current_magnitude = 0
    peak_magnitude = 0

    # Find the peak_magnitude
    for i in range(n3):
        current_magnitude = abs(hadamard_coeffs[i])
        if current_magnitude > peak_magnitude:
            peak_magnitude = current_magnitude
            decoded_byte = i

    # Compute the most significant bit of decoded_byte
    if hadamard_coeffs[decoded_byte] > 0:
        decoded_byte |= 0x80

    return decoded_byte


def decode(word: bytes, params: ParameterSet) -> bytes:
    '''dRM.Decode: the n1 bytes closest to the noisy n1 * n2 / 8-byte word. Byte i comes from block i,
    bytes i * n2 / 8 to (i + 1) * n2 / 8 of word: expand_and_sum, then hadamard, then find_peaks.'''
    message = [0] * params.n1
    n2_bytes = params.n2 // 8
    
    for i in range(params.n1):
        duplicated_word = word[i * n2_bytes : (i+1) * n2_bytes]
        bit_sums = expand_and_sum(duplicated_word, params)
        hadamard_coeffs = hadamard(bit_sums, params)
        message[i] = find_peaks(hadamard_coeffs)

    return bytes(message)
