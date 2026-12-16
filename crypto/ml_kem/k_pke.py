'''K-PKE (FIPS 203, Section 5): the public-key encryption scheme inside ML-KEM. It isn't secure on its
own (it's only secure against eavesdroppers, not people sending crafted ciphertexts), so nothing but
kem.py should use it.'''

# Local Imports
from crypto.ml_kem.encoding import byte_decode, byte_encode, compress, decompress
from crypto.ml_kem.hashes import g, prf, xof
from crypto.ml_kem.parameters import ParameterSet
from crypto.ml_kem.polynomials import Matrix, Polynomial, Vector
from crypto.ml_kem.sampling import sample_ntt, sample_poly_cbd


def _generate_A_hat(k: int, rho: bytes) -> Matrix:
    '''k x k matrix of Vectors, full of NttPolynomials.'''
    return Matrix(Vector(sample_ntt(xof(rho, i, j)) for i in range(k)) for j in range(k))



def keygen(params: ParameterSet, d: bytes) -> tuple[bytes, bytes]:
    '''Algorithm 13, K-PKE.KeyGen: (ek_PKE, dk_PKE) from the 32-byte seed d. Note that G is applied to d
    followed by the single byte k.'''

    k = params.k

    rho, sigma = g(d + k.to_bytes())
    N = 0

    A_hat: Matrix = _generate_A_hat(k, rho)

    # Generate s
    s = Vector(sample_poly_cbd(prf(params.eta1, sigma, N + i), params.eta1) for i in range(k))
    N += k

    e = Vector(sample_poly_cbd(prf(params.eta1, sigma, N + i), params.eta1) for i in range(k))
    N += k

    s_hat: Vector = s.ntt()
    e_hat: Vector = e.ntt()
    t_hat: Vector = (A_hat @ s_hat) + e_hat

    ek_pke = b''.join(byte_encode(t_hat[i], 12) for i in range(len(t_hat))) + rho
    dk_pke = b''.join(byte_encode(s_hat[i], 12) for i in range(len(t_hat)))

    return ek_pke, dk_pke



def encrypt(params: ParameterSet, ek: bytes, m: bytes, r: bytes) -> bytes:
    '''Algorithm 14, K-PKE.Encrypt: encrypts the 32-byte message m with ek, using the 32-byte randomness r.'''
    k, eta1, eta2, du, dv = params.k, params.eta1, params.eta2, params.du, params.dv
    N = 0

    t_hat = Vector(byte_decode(ek[384*i : 384*(i+1)], 12, ntt=True) for i in range(k))
    rho = ek[384*k : 384*k + 32]

    A_hat: Matrix = _generate_A_hat(k, rho)

    y  = Vector(sample_poly_cbd(prf(eta1, r, N + i), eta1) for i in range(k))
    N += k

    e1 = Vector(sample_poly_cbd(prf(eta2, r, N + i), eta2) for i in range(k))
    N += k

    e2: Polynomial = sample_poly_cbd(prf(eta2, r, N), eta2)

    y_hat = y.ntt()

    u: Vector = (A_hat.transpose() @ y_hat).ntt_inverse() + e1

    mu = Polynomial(decompress(b, 1) for b in byte_decode(m, 1))

    v: Polynomial = (t_hat.dot(y_hat)).ntt_inverse() + e2 + mu

    c1 = b''.join(byte_encode(Polynomial(compress(u_i_k, du) for u_i_k in u_k), du) for u_k in u)
    c2 = byte_encode(Polynomial(compress(v_i_k, dv) for v_i_k in v), dv)

    return c1 + c2



def decrypt(params: ParameterSet, dk: bytes, c: bytes) -> bytes:
    '''Algorithm 15, K-PKE.Decrypt: the 32-byte message from the ciphertext c.'''
    k, du, dv = params.k, params.du, params.dv
    
    c1 = c[ : 32 * du * k]
    c2 = c[32 * du * k : 32 * (du*k + dv)]
    
    c1_slices = [c1[32 * du * j : 32 * du * (j+1)] for j in range(k)]
    u_prime = Vector(Polynomial(decompress(b, du) for b in byte_decode(c1_slice, du)) for c1_slice in c1_slices)
    v_prime = Polynomial(decompress(b, dv) for b in byte_decode(c2, dv))

    dk_slices = [dk[384 * j : 384 * (j+1)] for j in range(k)]
    s_hat = Vector(byte_decode(dk_slice, 12, ntt=True) for dk_slice in dk_slices)

    w: Polynomial = v_prime - s_hat.dot(u_prime.ntt()).ntt_inverse()

    m = bytes(byte_encode(Polynomial(compress(b, 1) for b in w), 1))
    return m
