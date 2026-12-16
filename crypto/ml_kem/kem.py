'''ML-KEM (FIPS 203, Sections 6 and 7).

The _internal functions take their randomness as arguments, so they give the same answer every time:
that's what the NIST test vectors check. The others (keygen, encaps, decaps) are what the app calls:
they get randomness from the secrets module and check their inputs first (Section 7).'''

from hmac import compare_digest
from secrets import token_bytes

from crypto.ml_kem import k_pke

# Local Imports
from crypto.ml_kem.encoding import byte_decode, byte_encode
from crypto.ml_kem.hashes import g, h, j
from crypto.ml_kem.parameters import ParameterSet


class InvalidKey(ValueError):
    '''An encapsulation or decapsulation key that fails the checks in Section 7.2 or 7.3.'''


#########################################################################################
# DETERMINISTIC (Section 6): checked against NIST's vectors
def keygen_internal(params: ParameterSet, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    '''Algorithm 16, ML-KEM.KeyGen_internal: (ek, dk) from two 32-byte seeds. dk is
    dk_PKE || ek || H(ek) || z.'''
    ek_pke, dk_pke = k_pke.keygen(params, d)
    
    ek = ek_pke                   # KEM encaps key is just the PKE encryption key
    dk = dk_pke + ek + h(ek) + z  # KEM decaps keys includes the PKE decryption key
    return ek, dk


def encaps_internal(params: ParameterSet, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    '''Algorithm 17, ML-KEM.Encaps_internal: (K, c), the 32-byte shared key and the ciphertext, using the
    32-byte randomness m.'''
    K, r = g(m + h(ek))                # derive shared secret key K and randomness r
    c = k_pke.encrypt(params, ek, m, r)  # encrypt m using K-PKE with randomness r
    return K, c



def decaps_internal(params: ParameterSet, dk: bytes, c: bytes) -> bytes:
    '''Algorithm 18, ML-KEM.Decaps_internal: the 32-byte shared key from the ciphertext c. If re-encrypting
    doesn't give c back (the ciphertext was changed), return the "implicit rejection" key J(z || c)
    instead: never raise an error or return early, which would tell an attacker it failed.'''
    k = params.k
    
    dk_pke = dk[0 : 384*k]                  # extract (from KEM decaps key) the PKE decryption key
    ek_pke = dk[384*k : 768*k + 32]         # extract PKE encryption key
    h = dk[768*k + 32 : 768*k + 64]         # extract hash of PKE encryption key
    z = dk[768*k + 64 : 768*k + 96]         # extract implicit rejection value

    m_prime = k_pke.decrypt(params, dk_pke, c)  # decrypt ciphertext

    K_prime, r_prime = g(m_prime + h)
    K_overbar = j(z + c)

    c_prime = k_pke.encrypt(params, ek_pke, m_prime, r_prime)  # re-encrypt using derived randomness r

    # Compare the re-encrpyted ciphertext to the original. If it doesn't match, the message has been
    # tampered with, so return 'implicity rejected' shared secret key (K_overbar)
    return K_overbar if not compare_digest(c, c_prime) else K_prime


#########################################################################################
# INPUT CHECKS (Section 7)
def check_encapsulation_key(params: ParameterSet, ek: bytes) -> bool:
    '''Section 7.2: ek is the right length, and each 12-bit coefficient in its first 384k bytes is less
    than Q (ByteEncode_12(ByteDecode_12(...)) gives the same bytes back).'''
    k = params.k

    # 1: Type Check
    if not isinstance(ek, bytes):
        return False
    if len(ek) != 384*k + 32:
        return False

    # 2: Modulus Check
    ek_slices = [ek[384*i : 384*(i+1)] for i in range(k)]
    test = b''.join(byte_encode(byte_decode(ek_slice, 12), 12) for ek_slice in ek_slices)
    return compare_digest(test, ek[0 : 384*k])


def check_decapsulation_key(params: ParameterSet, dk: bytes) -> bool:
    '''Section 7.3: dk is the right length, and the hash stored in it matches H(ek) of the ek stored in it.'''
    k = params.k
    
    # 1: Ciphertext type check
    # (skipped)

    # 2: Type Check
    if not isinstance(dk, bytes):
        return False
    if len(dk) != 768*k + 96:
        return False

    # 3: Hash Check
    test = h(dk[384*k : 768*k + 32])
    return compare_digest(test, dk[768*k + 32 : 768*k + 64])



#########################################################################################
# FOR THE APP (Algorithms 19 to 21)
def keygen(params: ParameterSet) -> tuple[bytes, bytes]:
    '''Algorithm 19, ML-KEM.KeyGen: (ek, dk), from 64 random bytes from the secrets module.'''
    d = token_bytes(32)
    z = token_bytes(32)
    return keygen_internal(params, d, z)


def encaps(params: ParameterSet, ek: bytes) -> tuple[bytes, bytes]:
    '''Algorithm 20, ML-KEM.Encaps: (K, c). Raises InvalidKey if check_encapsulation_key fails.'''
    if not check_encapsulation_key(params, ek):
        raise InvalidKey('Encapsulation Key Check Failed')

    m = token_bytes(32)
    return encaps_internal(params, ek, m)


def decaps(params: ParameterSet, dk: bytes, c: bytes) -> bytes:
    '''Algorithm 21, ML-KEM.Decaps: K. Raises InvalidKey if check_decapsulation_key fails, or ValueError
    if c is the wrong length.'''
    if not check_decapsulation_key(params, dk):
        raise InvalidKey('Decapsulation Key Check Failed')
    
    return decaps_internal(params, dk, c)
