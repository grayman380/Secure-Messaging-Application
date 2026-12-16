'''Sampling polynomials from random bytes (FIPS 203, Section 4.2.2).'''

# Local Imports
from crypto.ml_kem.encoding import bytes_to_bits
from crypto.ml_kem.parameters import Q
from crypto.ml_kem.polynomials import NttPolynomial, Polynomial
from crypto.shake_stream import ShakeStream


def sample_ntt(stream: ShakeStream) -> NttPolynomial:
    '''Algorithm 7, SampleNTT: a polynomial with coefficients uniform in range(Q), already in the NTT
    domain. Read 3 bytes at a time from the stream (hashes.xof(rho, column, row)); each 3 bytes give two
    12-bit candidates, kept if less than Q, until there are 256.'''
    a_hat = [0] * 256
    j = 0
    while j < 256:
        C = stream.squeeze(3)
        d1 = C[0] + 256 * (C[1] % 16)
        d2 = (C[1] // 16) + (16 * C[2])
        
        if d1 < Q:
            a_hat[j] = d1
            j += 1
        if d2 < Q and j < 256:
            a_hat[j] = d2
            j += 1

    return NttPolynomial(a_hat)


def sample_poly_cbd(data: bytes, eta: int) -> Polynomial:
    '''Algorithm 8, SamplePolyCBD_eta: 64 * eta bytes (from hashes.prf) to a polynomial of small "noise"
    coefficients in [-eta, eta], each stored mod Q (so -1 is Q - 1).'''
    b = bytes_to_bits(data)
    f = [0] * 256
    
    for i in range(256):
        x = sum(b[2*i*eta + j] for j in range(eta))
        y = sum(b[2*i*eta + eta + j] for j in range(eta))
        f[i] = (x - y) % Q

    return Polynomial(f)