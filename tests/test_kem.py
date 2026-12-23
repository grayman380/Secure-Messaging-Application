'''Tests for crypto/kem.py: ML-KEM and HQC used together as one KEM.
Run from the project root: ./venv/bin/python -m unittest tests.test_kem'''

# Python Imports
import unittest

# Local Imports
from crypto import kem
from crypto.hqc import kem as hqc
from crypto.ml_kem import kem as ml_kem
from protocol import Protocol

HYBRID = kem.for_curve('P-256')  # ML-KEM-512 + HQC-1: the quickest


class TestLevels(unittest.TestCase):

    def test_every_supported_curve_has_a_level(self):
        expected = {'P-224': 'ML-KEM-512+HQC-1', 'P-256': 'ML-KEM-512+HQC-1',
                    'P-384': 'ML-KEM-768+HQC-3', 'P-521': 'ML-KEM-1024+HQC-5'}
        self.assertEqual(set(expected), set(Protocol.SUPPORTED_CURVES))
        for curve, name in expected.items():
            with self.subTest(curve=curve):
                self.assertEqual(kem.for_curve(curve).name, name)

    def test_an_unknown_curve_is_refused(self):
        for curve in ('Curve25519', 'p-256', ''):
            with self.subTest(curve=curve), self.assertRaises(ValueError):
                kem.for_curve(curve)

    def test_sizes_are_both_schemes_together(self):
        for curve in Protocol.SUPPORTED_CURVES:
            hybrid = kem.for_curve(curve)
            with self.subTest(curve=curve):
                self.assertEqual(hybrid.encapsulation_key_size,
                                 hybrid.ml_kem.encapsulation_key_size + hybrid.hqc.encapsulation_key_size)
                self.assertEqual(hybrid.decapsulation_key_size,
                                 hybrid.ml_kem.decapsulation_key_size + hybrid.hqc.decapsulation_key_size)
                self.assertEqual(hybrid.ciphertext_size, hybrid.ml_kem.ciphertext_size + hybrid.hqc.ciphertext_size)
        self.assertEqual(kem.for_curve('P-521').encapsulation_key_size, 1568 + 7237)
        self.assertEqual(kem.for_curve('P-521').ciphertext_size, 1568 + 14421)


class TestHybridKem(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.ek, cls.dk = HYBRID.keygen()
        cls.key, cls.c = HYBRID.encaps(cls.ek)
        cls.ml_kem_c_size = HYBRID.ml_kem.ciphertext_size

    def test_sizes(self):
        self.assertEqual(len(self.ek), HYBRID.encapsulation_key_size)
        self.assertEqual(len(self.dk), HYBRID.decapsulation_key_size)
        self.assertEqual(len(self.c), HYBRID.ciphertext_size)
        self.assertEqual(len(self.key), 64)

    def test_both_sides_agree(self):
        self.assertEqual(HYBRID.decaps(self.dk, self.c), self.key)

    def test_each_half_is_that_schemes_own(self):
        # ek, dk, c and K are ML-KEM's part then HQC's, so each scheme alone gets its half of K
        ml_kem_ek_size = HYBRID.ml_kem.encapsulation_key_size
        ml_kem_dk_size = HYBRID.ml_kem.decapsulation_key_size
        self.assertTrue(ml_kem.check_encapsulation_key(HYBRID.ml_kem, self.ek[:ml_kem_ek_size]))
        self.assertEqual(ml_kem.decaps(HYBRID.ml_kem, self.dk[:ml_kem_dk_size], self.c[:self.ml_kem_c_size]),
                         self.key[:32])
        self.assertEqual(hqc.decaps(HYBRID.hqc, self.dk[ml_kem_dk_size:], self.c[self.ml_kem_c_size:]),
                         self.key[32:])

    def test_every_encapsulation_is_new(self):
        key, c = HYBRID.encaps(self.ek)
        self.assertNotEqual(key, self.key)
        self.assertNotEqual(c, self.c)
        self.assertNotEqual(HYBRID.keygen()[0], self.ek)

    def test_a_tampered_ciphertext_changes_only_its_schemes_half(self):
        # Neither scheme raises: each gives its rejection key, so the X3DH ends up with a different secret
        first, last = bytearray(self.c), bytearray(self.c)
        first[0] ^= 1    # in ML-KEM's ciphertext
        last[-1] ^= 1    # in HQC's (its salt)
        tampered_ml_kem = HYBRID.decaps(self.dk, bytes(first))
        tampered_hqc = HYBRID.decaps(self.dk, bytes(last))
        self.assertNotEqual(tampered_ml_kem[:32], self.key[:32])
        self.assertEqual(tampered_ml_kem[32:], self.key[32:])
        self.assertEqual(tampered_hqc[:32], self.key[:32])
        self.assertNotEqual(tampered_hqc[32:], self.key[32:])

    def test_another_key_pair_gets_a_different_secret(self):
        _, other_dk = HYBRID.keygen()
        self.assertNotEqual(HYBRID.decaps(other_dk, self.c), self.key)

    def test_wrong_lengths_are_refused(self):
        for ek in (self.ek[:-1], self.ek + b'\x00', b''):
            with self.subTest(ek=len(ek)), self.assertRaises(ValueError):
                HYBRID.encaps(ek)
        for dk in (self.dk[:-1], self.dk + b'\x00'):
            with self.subTest(dk=len(dk)), self.assertRaises(ValueError):
                HYBRID.decaps(dk, self.c)
        for c in (self.c[:-1], self.c + b'\x00'):
            with self.subTest(c=len(c)), self.assertRaises(ValueError):
                HYBRID.decaps(self.dk, c)
        with self.assertRaises(ValueError):  # another level's key
            HYBRID.encaps(kem.for_curve('P-384').keygen()[0])


class TestCheckEncapsulationKey(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.ek, _ = HYBRID.keygen()

    def test_a_real_key_passes(self):
        self.assertTrue(HYBRID.check_encapsulation_key(self.ek))

    def test_wrong_lengths_fail(self):
        for ek in (self.ek[:-1], self.ek + b'\x00', b'', kem.for_curve('P-521').keygen()[0]):
            with self.subTest(length=len(ek)):
                self.assertFalse(HYBRID.check_encapsulation_key(ek))

    def test_an_ml_kem_coefficient_too_big_fails(self):
        # The first 12 bits are the first coefficient: 0xFFF = 4095 isn't below q = 3329
        bad = bytearray(self.ek)
        bad[0] = 0xFF
        bad[1] |= 0x0F
        self.assertFalse(HYBRID.check_encapsulation_key(bytes(bad)))
        with self.assertRaises(ValueError):  # and encaps refuses it
            HYBRID.encaps(bytes(bad))


class TestSignedDataAndKeyId(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.ek, _ = HYBRID.keygen()

    def test_signed_data_is_the_name_then_the_key(self):
        name = HYBRID.name.encode('ascii')
        self.assertEqual(HYBRID.signed_data(self.ek), bytes([len(name)]) + name + self.ek)

    def test_signed_data_depends_on_the_level_and_the_key(self):
        other_ek, _ = HYBRID.keygen()
        self.assertNotEqual(HYBRID.signed_data(self.ek), HYBRID.signed_data(other_ek))
        self.assertNotEqual(HYBRID.signed_data(self.ek), kem.for_curve('P-384').signed_data(self.ek))
        # P-224 and P-256 share a level, so a key is signed the same way for both
        self.assertEqual(HYBRID.signed_data(self.ek), kem.for_curve('P-224').signed_data(self.ek))

    def test_key_id(self):
        key_id = kem.key_id(self.ek)
        self.assertEqual(len(key_id), kem.KEY_ID_BYTES)
        self.assertEqual(key_id, kem.key_id(bytes(self.ek)))
        self.assertNotEqual(key_id, kem.key_id(HYBRID.keygen()[0]))


if __name__ == '__main__':
    unittest.main()
