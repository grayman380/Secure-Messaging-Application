'''HQC's parameter sets (Section 4.1 of the specification, and HQC's reference code v5.1.0).'''

# Python Imports
from dataclasses import dataclass

SEED_BYTES: int = 32           # every seed, and the shared key
SALT_BYTES: int = 16
SHARED_SECRET_BYTES: int = 32
GF_POLYNOMIAL: int = 0x11B     # x^8 + x^4 + x^3 + x + 1: GF(2^8) is bytes multiplied mod this (Section 3.5)
ALPHA: int = 0x03              # the primitive element of GF(2^8): its powers give every non-zero byte (Section 2.1)
REED_MULLER_LENGTH: int = 128  # RM(1, 7) codewords are 128 bits
HADAMARD_STAGES: int = 7           # the Hadamard transform over 128 = 2^7 values takes 7 stages (Table 2)
HADAMARD_REGISTER_SIZE: int = 64   # each stage makes 64 sums and 64 differences (Table 2)


@dataclass(frozen=True)
class ParameterSet:
    '''One of the three HQC parameter sets. Sizes are in bytes.'''
    name: str
    n: int        # vectors have n bits: a prime, so X^n - 1 has the right structure
    n1: int       # Reed-Solomon codewords have n1 symbols (bytes)
    n2: int       # each symbol becomes n2 bits: an RM(1, 7) codeword repeated n2 / 128 times
    k: int        # the message has k bytes (the Reed-Solomon code's dimension)
    delta: int    # Reed-Solomon corrects up to delta wrong symbols
    omega: int    # the 1s in each secret key vector, x and y
    omega_r: int  # the 1s in r1 and r2 when encrypting
    omega_e: int  # the 1s in e when encrypting
    mask_n: int

    @property
    def multiplicity(self) -> int:
        '''How many times each Reed-Muller codeword is repeated.'''
        return self.n2 // REED_MULLER_LENGTH

    @property
    def n1n2(self) -> int:
        '''The bits in a concatenated codeword, and in the truncated vector v.'''
        return self.n1 * self.n2

    @property
    def rejection_threshold(self) -> int:
        '''For sampling a position below n from 24 random bits without bias (Section 3.3): the largest
        multiple of n that fits in 24 bits. A 24-bit value at or above it is rejected.'''
        return (2 ** 24 // self.n) * self.n

    @property
    def vector_bytes(self) -> int:
        return (self.n + 7) // 8

    @property
    def truncated_vector_bytes(self) -> int:
        return (self.n1n2 + 7) // 8

    @property
    def encapsulation_key_size(self) -> int:
        '''ek = seed_ek || s'''
        return SEED_BYTES + self.vector_bytes

    decapsulation_key_size: int = SEED_BYTES  # dk = seed_KEM: everything else is worked out from it

    @property
    def ciphertext_size(self) -> int:
        '''c = u || v || salt'''
        return self.vector_bytes + self.truncated_vector_bytes + SALT_BYTES


HQC_1 = ParameterSet('HQC-1', n=17669, n1=46, n2=384, k=16, delta=15, omega=67, omega_r=76, omega_e=76, mask_n=0x1F)
HQC_3 = ParameterSet('HQC-3', n=35851, n1=56, n2=640, k=24, delta=16, omega=101, omega_r=114, omega_e=114, mask_n=0x07)
HQC_5 = ParameterSet('HQC-5', n=57637, n1=90, n2=640, k=32, delta=29, omega=132, omega_r=150, omega_e=150, mask_n=0x1F)  # the one to use

PARAMETER_SETS: dict[str, ParameterSet] = {params.name: params for params in (HQC_1, HQC_3, HQC_5)}
