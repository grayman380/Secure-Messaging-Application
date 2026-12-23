'''
Outline:
ML-KEM and HQC used together, as one KEM. Every key exchange in the app uses both, alongside
elliptic curve Diffie-Hellman, so an attacker has to break all three to learn the shared secret:
ECDH (broken by a quantum computer), ML-KEM (lattices) and HQC (error-correcting codes).

Each part is the two schemes' parts joined, ML-KEM first, at fixed lengths for the level:
    ek = ek_ML-KEM || ek_HQC
    dk = dk_ML-KEM || dk_HQC
    c  = c_ML-KEM  || c_HQC
    K  = K_ML-KEM  || K_HQC     (64 bytes: both shared secrets, for the caller's KDF)

The level follows the server's curve, so all three are about as strong as each other.
'''

# Python Imports
from dataclasses import dataclass
from hashlib import sha3_256

# Local Imports
from crypto.hqc import kem as hqc
from crypto.hqc.parameters import PARAMETER_SETS as HQC_PARAMETER_SETS
from crypto.hqc.parameters import ParameterSet as HqcParameterSet
from crypto.ml_kem import kem as ml_kem
from crypto.ml_kem.parameters import PARAMETER_SETS as ML_KEM_PARAMETER_SETS
from crypto.ml_kem.parameters import ParameterSet as MlKemParameterSet

# Curve name -> (ML-KEM parameter set, HQC parameter set) at about the same security level
LEVELS: dict[str, tuple[str, str]] = {
    'P-224': ('ML-KEM-512', 'HQC-1'),
    'P-256': ('ML-KEM-512', 'HQC-1'),
    'P-384': ('ML-KEM-768', 'HQC-3'),
    'P-521': ('ML-KEM-1024', 'HQC-5'),
}

KEY_ID_BYTES: int = 32  # key_id() is a SHA3-256 hash


@dataclass(frozen=True)
class HybridKem:
    '''ML-KEM and HQC at one level. Use for_curve() to get the one for a curve.'''
    ml_kem: MlKemParameterSet
    hqc: HqcParameterSet

    @property
    def name(self) -> str:
        '''Both parameter sets' names, e.g. 'ML-KEM-1024+HQC-5'. Goes in what's signed.'''
        return f'{self.ml_kem.name}+{self.hqc.name}'

    @property
    def encapsulation_key_size(self) -> int:
        return self.ml_kem.encapsulation_key_size + self.hqc.encapsulation_key_size

    @property
    def decapsulation_key_size(self) -> int:
        return self.ml_kem.decapsulation_key_size + self.hqc.decapsulation_key_size

    @property
    def ciphertext_size(self) -> int:
        return self.ml_kem.ciphertext_size + self.hqc.ciphertext_size

    def keygen(self) -> tuple[bytes, bytes]:
        '''(ek, dk): a key pair from each scheme, joined as in the outline.'''
        ml_kem_ek, ml_kem_dk = ml_kem.keygen(self.ml_kem)
        hqc_ek, hqc_dk = hqc.keygen(self.hqc)
        return ml_kem_ek + hqc_ek, ml_kem_dk + hqc_dk

    def _split_ek(self, ek: bytes) -> tuple[bytes, bytes]:
        '''Splits the ek into the ML-LEM and HQC sections. Assumes the ek is the correct combined length.'''
        return ek[:self.ml_kem.encapsulation_key_size], ek[self.ml_kem.encapsulation_key_size:]

    def _split_dk(self, dk: bytes) -> tuple[bytes, bytes]:
        '''Splits the dk into the ML-LEM and HQC sections. Assumes the dk is the correct combined length.'''
        return dk[:self.ml_kem.decapsulation_key_size], dk[self.ml_kem.decapsulation_key_size:]

    def encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        '''(K, c): split ek, encapsulate to each half, and join the secrets and ciphertexts.
        Raises ValueError (ml_kem.InvalidKey is one) if ek is the wrong length or fails ML-KEM's check.'''
        if len(ek) != self.encapsulation_key_size:
            raise ValueError(f'Invalid ek size of {len(ek)}. Must be {self.encapsulation_key_size:}')

        ml_kem_ek, hqc_ek = self._split_ek(ek)

        ml_kem_encap_key, ml_kem_ciphertext = ml_kem.encaps(self.ml_kem, ml_kem_ek)
        hqc_encap_key, hqc_ciphertext = hqc.encaps(self.hqc, hqc_ek)

        return ml_kem_encap_key + hqc_encap_key, ml_kem_ciphertext + hqc_ciphertext

    def decaps(self, dk: bytes, c: bytes) -> bytes:
        '''K: split dk and c, decapsulate each half, and join the secrets. Raises ValueError if dk
        or c is the wrong length. A tampered c doesn't raise: both schemes return their rejection key,
        so the X3DH just ends up with a different secret and the first message fails to decrypt.'''
        if len(dk) != self.decapsulation_key_size:
            raise ValueError(f'Invalid dk size of {len(dk)}. Must be {self.decapsulation_key_size:}')
        if len(c) != self.ciphertext_size:
            raise ValueError(f'Invalid ciphertext size of {len(c)}. Must be {self.ciphertext_size:}')

        ml_kem_dk, hqc_dk = self._split_dk(dk)

        ml_kem_ciphertext = c[:self.ml_kem.ciphertext_size]
        hqc_ciphertext = c[self.ml_kem.ciphertext_size:]

        # Derive shared secret key for each sheme
        ml_kem_K = ml_kem.decaps(self.ml_kem, ml_kem_dk, ml_kem_ciphertext)
        hqc_K = hqc.decaps(self.hqc, hqc_dk, hqc_ciphertext)
        return ml_kem_K + hqc_K


    def check_encapsulation_key(self, ek: bytes) -> bool:
        '''Whether ek is the right length and its ML-KEM half passes ml_kem.check_encapsulation_key.
        HQC has no check beyond the length. Protocol uses this like it checks points are on the curve.'''
        if len(ek) != self.encapsulation_key_size:
            return False

        ml_kem_ek, hqc_ek = self._split_ek(ek)

        return ml_kem.check_encapsulation_key(self.ml_kem, ml_kem_ek) and \
               len(hqc_ek) == self.hqc.encapsulation_key_size


    def signed_data(self, ek: bytes) -> bytes:
        '''What an identity key signs for a KEM prekey: one byte giving the name's length, the name
        (ASCII), then ek. The name stops a key being presented as one for another level, and its
        length byte stops the name and key running into each other (like server_hello_signed_data).'''
        return len(self.name).to_bytes(1) + self.name.encode() + ek


def for_curve(curve_name: str) -> HybridKem:
    '''The HybridKem for a curve, from LEVELS. Raises ValueError for a curve that isn't in it.'''
    kem = LEVELS.get(curve_name)
    if kem is not None:
        ml_kem_name, hqc_name = kem
        return HybridKem(ML_KEM_PARAMETER_SETS[ml_kem_name], HQC_PARAMETER_SETS[hqc_name])

    raise ValueError('Invalid Curve Name.')


def key_id(ek: bytes) -> bytes:
    '''SHA3-256 of ek: how X3DHInit says which KEM prekey Alice encapsulated to, without sending the
    whole key back (8.8 KB at P-521).'''
    return sha3_256(ek).digest()
