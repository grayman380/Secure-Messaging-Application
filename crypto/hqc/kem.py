'''HQC-KEM (Section 3.7).

The _internal functions take their randomness as arguments, so they give the same answer every time:
that's what the test vectors check. keygen and encaps are what the app calls: they get their randomness
from the secrets module.'''

# Local Imports
from crypto.hqc.parameters import ParameterSet


def expand_decapsulation_key(params: ParameterSet, dk: bytes) -> tuple[bytes, bytes]:
    '''(seed_PKE, sigma): from xof(dk, domain=params.k), the first 32 bytes, then the next k. dk is
    seed_KEM: everything else is worked out from it.'''
    raise NotImplementedError('expanding seed_KEM (HQC Section 3.7)')


def keygen_internal(params: ParameterSet, seed_kem: bytes) -> tuple[bytes, bytes]:
    '''HQC-KEM.Keygen from the 32-byte seed_KEM: (ek, dk), where ek = ek_PKE from pke.keygen(seed_PKE)
    and dk = seed_KEM.'''
    raise NotImplementedError('HQC-KEM.Keygen (HQC Section 3.7)')


def encaps_internal(params: ParameterSet, ek: bytes, m: bytes, salt: bytes) -> tuple[bytes, bytes]:
    '''HQC-KEM.Encaps with the randomness given: (K, c), the shared key and the ciphertext, for the k-byte
    m and the 16-byte salt. (K, theta) = G(H(ek), m, salt); (u, v) = pke.encrypt(ek, m, theta);
    c = u || v || salt, the vectors as bytes.'''
    raise NotImplementedError('HQC-KEM.Encaps (HQC Section 3.7)')


def decaps(params: ParameterSet, dk: bytes, c: bytes) -> bytes:
    '''HQC-KEM.Decaps: K. Decrypt to m', work out (K', theta') = G(H(ek), m', salt), and encrypt m' again.
    If that gives back the same u, v and salt, return K'; otherwise return the rejection key
    J(H(ek), sigma, u, v, salt), from the ciphertext's own u, v and salt. Never raise or return early on
    a bad ciphertext: an attacker mustn't be able to tell.'''
    raise NotImplementedError('HQC-KEM.Decaps (HQC Section 3.7)')


def keygen(params: ParameterSet) -> tuple[bytes, bytes]:
    '''(ek, dk) from 32 random bytes from the secrets module.'''
    raise NotImplementedError('HQC-KEM.Keygen with fresh randomness')


def encaps(params: ParameterSet, ek: bytes) -> tuple[bytes, bytes]:
    '''(K, c), with a random m (k bytes) then a random salt (16 bytes) from the secrets module. Raise
    ValueError if ek is the wrong length.'''
    raise NotImplementedError('HQC-KEM.Encaps with fresh randomness')
