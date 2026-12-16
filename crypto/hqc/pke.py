'''HQC-PKE (Section 3.6): the encryption scheme inside HQC-KEM. Like K-PKE in ML-KEM, it isn't safe on its
own; only kem.py should use it.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet


def secret_vectors(params: ParameterSet, seed_dk: bytes) -> tuple[int, int]:
    '''(y, x): from xof(seed_dk), y then x, each with fixed_weight_by_rejection and omega 1s. Decrypting
    needs only y, but has to sample it the same way.'''
    raise NotImplementedError('the secret vectors (HQC Section 3.6)')


def public_vector_h(params: ParameterSet, seed_ek: bytes) -> int:
    '''h: random_vector from xof(seed_ek).'''
    raise NotImplementedError('the public vector h (HQC Section 3.6)')


def keygen(params: ParameterSet, seed: bytes) -> tuple[bytes, bytes]:
    '''HQC-PKE.Keygen: (ek_PKE, dk_PKE) from the 32-byte seed_PKE. (seed_dk, seed_ek) = I(seed_PKE);
    s = x + h * y; ek_PKE = seed_ek || s as bytes; dk_PKE = seed_dk.'''
    raise NotImplementedError('HQC-PKE.Keygen (HQC Section 3.6)')


def encryption_vectors(params: ParameterSet, theta: bytes) -> tuple[int, int, int]:
    '''(r1, r2, e): from xof(theta), sampled in the order r2, e, r1 with fixed_weight (omega_r 1s for r1
    and r2, omega_e for e).'''
    raise NotImplementedError('the encryption vectors (HQC Section 3.6)')


def encrypt(params: ParameterSet, ek: bytes, m: bytes, theta: bytes) -> tuple[int, int]:
    '''HQC-PKE.Encrypt: (u, v), encrypting the k-byte message m using the 32-byte randomness theta.
    u = r1 + h * r2; v = code.encode(m) + Truncate(s * r2 + e).'''
    raise NotImplementedError('HQC-PKE.Encrypt (HQC Section 3.6)')


def decrypt(params: ParameterSet, dk: bytes, u: int, v: int) -> bytes:
    '''HQC-PKE.Decrypt: the k-byte message, code.decode(v - Truncate(u * y)).'''
    raise NotImplementedError('HQC-PKE.Decrypt (HQC Section 3.6)')
