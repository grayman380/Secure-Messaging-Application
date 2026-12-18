'''HQC-KEM (Section 3.7).

The _internal functions take their randomness as arguments, so they give the same answer every time:
that's what the test vectors check. keygen and encaps are what the app calls: they get their randomness
from the secrets module.'''

# Python Imports
import hmac
import secrets

# Local Imports
from crypto.hqc import hashes, pke, polynomials
from crypto.hqc.parameters import SALT_BYTES, SEED_BYTES, ParameterSet


def expand_decapsulation_key(params: ParameterSet, dk: bytes) -> tuple[bytes, bytes]:
    '''(seed_PKE, sigma): from xof(dk, domain=params.k), the first 32 bytes, then the next k. dk is
    seed_KEM: everything else is worked out from it.

    The specification's pseudocode starts this XOF with XOF.Init(seed_KEM) alone, but its own test vectors
    (and reference code) add the byte k after seed_KEM: without it, seed_PKE comes out different.'''
    stream = hashes.xof(dk, domain=params.k)
    seed_pke = stream.squeeze(SEED_BYTES)
    sigma = stream.squeeze(params.k)
    return seed_pke, sigma


def keygen_internal(params: ParameterSet, seed_kem: bytes) -> tuple[bytes, bytes]:
    '''HQC-KEM.Keygen from the 32-byte seed_KEM: (ek, dk), where ek = ek_PKE from pke.keygen(seed_PKE)
    and dk = seed_KEM.'''
    # Compute seed_PKE (sigma is read from the same XOF afterwards, so taking it too changes nothing)
    seed_pke, _ = expand_decapsulation_key(params, seed_kem)

    # Compute the HQC-PKE key pair, then the HQC-KEM one
    ek_pke, _ = pke.keygen(params, seed_pke)
    return ek_pke, seed_kem


def _ciphertext_bytes(params: ParameterSet, u: int, v: int, salt: bytes) -> bytes:
    '''c_KEM = (c_PKE, salt) as bytes: u || v || salt.'''
    return polynomials.to_bytes(u, params.vector_bytes) + polynomials.to_bytes(v, params.truncated_vector_bytes) + salt


def encaps_internal(params: ParameterSet, ek: bytes, m: bytes, salt: bytes) -> tuple[bytes, bytes]:
    '''HQC-KEM.Encaps with the randomness given: (K, c), the shared key and the ciphertext, for the k-byte
    m and the 16-byte salt. (K, theta) = G(H(ek), m, salt); (u, v) = pke.encrypt(ek, m, theta);
    c = u || v || salt, the vectors as bytes.'''
    # Compute the shared key K and the ciphertext c_KEM
    key, theta = hashes.hash_g(hashes.hash_h(ek), m, salt)
    u, v = pke.encrypt(params, ek, m, theta)
    return key, _ciphertext_bytes(params, u, v, salt)


def decaps(params: ParameterSet, dk: bytes, c: bytes) -> bytes:
    '''HQC-KEM.Decaps: K. Decrypt to m', work out (K', theta') = G(H(ek), m', salt), and encrypt m' again.
    If that gives back the same u, v and salt, return K'; otherwise return the rejection key
    J(H(ek), sigma, u, v, salt), from the ciphertext's own u, v and salt. Never raise or return early on
    a bad ciphertext: an attacker mustn't be able to tell. The one exception is a ciphertext of the wrong
    length (ValueError), which can't be split into u, v and salt; its length is public anyway.'''
    if len(c) != params.ciphertext_size:
        raise ValueError(f'an {params.name} ciphertext is {params.ciphertext_size} bytes, not {len(c)}')

    # Recompute (ek_PKE, dk_PKE)
    seed_pke, sigma = expand_decapsulation_key(params, dk)
    ek, dk_pke = pke.keygen(params, seed_pke)
    hash_ek = hashes.hash_h(ek)

    # Parse the ciphertext c_KEM
    u_bytes = c[:params.vector_bytes]
    v_bytes = c[params.vector_bytes:params.vector_bytes + params.truncated_vector_bytes]
    salt = c[-SALT_BYTES:]
    u, v = polynomials.from_bytes(u_bytes, params.n), polynomials.from_bytes(v_bytes, params.n1n2)

    # Compute the message m', then the shared key K' and the ciphertext c'_KEM
    m = pke.decrypt(params, dk_pke, u, v)
    key, theta = hashes.hash_g(hash_ek, m, salt)
    u_again, v_again = pke.encrypt(params, ek, m, theta)
    c_again = _ciphertext_bytes(params, u_again, v_again, salt)

    # Compute the rejection key K-bar, and use it if c'_KEM isn't c_KEM. Decoding here never fails
    # (it always returns its best guess), so the specification's m' = ⊥ case can't happen.
    rejection_key = hashes.hash_j(hash_ek, sigma, u_bytes, v_bytes, salt)
    return key if hmac.compare_digest(c_again, c) else rejection_key


def keygen(params: ParameterSet) -> tuple[bytes, bytes]:
    '''(ek, dk) from 32 random bytes from the secrets module.'''
    return keygen_internal(params, secrets.token_bytes(SEED_BYTES))


def encaps(params: ParameterSet, ek: bytes) -> tuple[bytes, bytes]:
    '''(K, c), with a random m (k bytes) then a random salt (16 bytes) from the secrets module. Raise
    ValueError if ek is the wrong length.'''
    if len(ek) != params.encapsulation_key_size:
        raise ValueError(f'an {params.name} encapsulation key is {params.encapsulation_key_size} bytes, not {len(ek)}')
    m = secrets.token_bytes(params.k)
    salt = secrets.token_bytes(SALT_BYTES)
    return encaps_internal(params, ek, m, salt)
