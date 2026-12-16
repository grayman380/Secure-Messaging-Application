'''ML-KEM's constants and parameter sets (FIPS 203, Section 8, Tables 2 and 3).'''

# Python Imports
from dataclasses import dataclass

N: int = 256     # coefficients in a polynomial
Q: int = 3329    # the modulus: 13 * 256 + 1, a prime
ZETA: int = 17   # a primitive 256th root of unity mod Q, for the NTT


@dataclass(frozen=True)
class ParameterSet:
    '''One of the three ML-KEM parameter sets (Table 2). Sizes are in bytes (Table 3).'''
    name: str
    k: int      # the matrix A is k x k; vectors have k polynomials
    eta1: int   # how wide the noise is for the secret s, e and the encryption randomness y
    eta2: int   # how wide the noise is for e1 and e2
    du: int     # bits kept per coefficient of u when compressing a ciphertext
    dv: int     # bits kept per coefficient of v

    @property
    def encapsulation_key_size(self) -> int:
        return 384 * self.k + 32

    @property
    def decapsulation_key_size(self) -> int:
        return 768 * self.k + 96

    @property
    def ciphertext_size(self) -> int:
        return 32 * (self.du * self.k + self.dv)

    shared_secret_size: int = 32


ML_KEM_512 = ParameterSet('ML-KEM-512', k=2, eta1=3, eta2=2, du=10, dv=4)     # about AES-128's security
ML_KEM_768 = ParameterSet('ML-KEM-768', k=3, eta1=2, eta2=2, du=10, dv=4)     # about AES-192's
ML_KEM_1024 = ParameterSet('ML-KEM-1024', k=4, eta1=2, eta2=2, du=11, dv=5)   # about AES-256's: the one to use

PARAMETER_SETS: dict[str, ParameterSet] = {params.name: params for params in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}
