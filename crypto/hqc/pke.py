'''HQC-PKE (Section 3.6): the encryption scheme inside HQC-KEM. Like K-PKE in ML-KEM, it isn't safe on its
own; only kem.py should use it.'''

# Local Imports
from crypto.hqc import code, hashes, polynomials, sampling
from crypto.hqc.parameters import SEED_BYTES, ParameterSet


def secret_vectors(params: ParameterSet, seed_dk: bytes) -> tuple[int, int]:
    '''(y, x): from xof(seed_dk), y then x, each with fixed_weight_by_rejection and omega 1s. Decrypting
    needs only y, but has to sample it the same way.'''
    stream = hashes.xof(seed_dk)
    y = sampling.fixed_weight_by_rejection(stream, params, params.omega)
    x = sampling.fixed_weight_by_rejection(stream, params, params.omega)
    return y, x


def public_vector_h(params: ParameterSet, seed_ek: bytes) -> int:
    '''h: random_vector from xof(seed_ek).'''
    return sampling.random_vector(hashes.xof(seed_ek), params)


def keygen(params: ParameterSet, seed: bytes) -> tuple[bytes, bytes]:
    '''HQC-PKE.Keygen: (ek_PKE, dk_PKE) from the 32-byte seed_PKE. (seed_dk, seed_ek) = I(seed_PKE);
    s = x + h * y; ek_PKE = seed_ek || s as bytes; dk_PKE = seed_dk.'''
    # Compute the dk_PKE and ek_PKE seeds
    seed_dk, seed_ek = hashes.hash_i(seed)

    # Compute the decryption key dk_PKE
    y, x = secret_vectors(params, seed_dk)
    dk = seed_dk

    # Compute the encryption key ek_PKE
    h = public_vector_h(params, seed_ek)
    s = x ^ polynomials.multiply(h, y, params)
    ek = seed_ek + polynomials.to_bytes(s, params.vector_bytes)

    return ek, dk


def encryption_vectors(params: ParameterSet, theta: bytes) -> tuple[int, int, int]:
    '''(r1, r2, e): from xof(theta), sampled in the order r2, e, r1 with fixed_weight (omega_r 1s for r1
    and r2, omega_e for e).'''
    stream = hashes.xof(theta)
    r2 = sampling.fixed_weight(stream, params, params.omega_r)
    e = sampling.fixed_weight(stream, params, params.omega_e)
    r1 = sampling.fixed_weight(stream, params, params.omega_r)
    return r1, r2, e


def encrypt(params: ParameterSet, ek: bytes, m: bytes, theta: bytes) -> tuple[int, int]:
    '''HQC-PKE.Encrypt: (u, v), encrypting the k-byte message m using the 32-byte randomness theta.
    u = r1 + h * r2; v = code.encode(m) + Truncate(s * r2 + e).'''
    # Parse the encryption key ek_PKE
    seed_ek, s = ek[:SEED_BYTES], polynomials.from_bytes(ek[SEED_BYTES:], params.n)
    h = public_vector_h(params, seed_ek)

    # Compute the ciphertext c_PKE
    r1, r2, e = encryption_vectors(params, theta)
    u = r1 ^ polynomials.multiply(h, r2, params)
    v = code.encode(m, params) ^ polynomials.truncate(polynomials.multiply(s, r2, params) ^ e, params)

    return u, v


def decrypt(params: ParameterSet, dk: bytes, u: int, v: int) -> bytes:
    '''HQC-PKE.Decrypt: the k-byte message, code.decode(v - Truncate(u * y)).'''
    # Recompute y from the decryption key dk_PKE (the specification samples only y, which comes first)
    y = sampling.fixed_weight_by_rejection(hashes.xof(dk), params, params.omega)

    # Compute the message (subtracting is XOR)
    return code.decode(v ^ polynomials.truncate(polynomials.multiply(u, y, params), params), params)
