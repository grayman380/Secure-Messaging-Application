'''Checks EllipticCurve.encrypt and decrypt (ECIES). There are no official vectors for this scheme as the app
builds it (its own KDF, then AES-GCM), so these are round trips: they catch encrypt and decrypt deriving the
key differently, and decrypt accepting something it shouldn't. Run from the project root:
    ./venv/bin/python -m unittest tests.test_ecies'''

# Python Imports
import unittest

# Local Imports
from crypto.aes.aes import InvalidTag
from crypto.ec.elliptic_curves import EllipticCurve, Point
from protocol import Protocol

MESSAGES: tuple[bytes, ...] = (b'', b'a', b'hello Bob', bytes(range(256)) * 3)


class TestEcies(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.curves = {name: EllipticCurve(name) for name in Protocol.SUPPORTED_CURVES}
        cls.keys = {name: ec.generate_key_pair() for name, ec in cls.curves.items()}

    def test_decrypt_undoes_encrypt(self):
        for name, ec in self.curves.items():
            for message in MESSAGES:
                with self.subTest(curve=name, length=len(message)):
                    ciphertext = ec.encrypt(message, self.keys[name].public)
                    self.assertEqual(ec.decrypt(ciphertext, self.keys[name]), message)

    def test_each_encryption_is_different(self):
        '''A fresh r (and IV) every time, so the same message never gives the same ciphertext.'''
        ec, keys = self.curves['P-256'], self.keys['P-256']
        first, second = ec.encrypt(b'same', keys.public), ec.encrypt(b'same', keys.public)
        self.assertNotEqual(first[:ec.signature_size], second[:ec.signature_size], 'R was reused')
        self.assertNotEqual(first, second)

    def test_the_wrong_private_key_is_rejected(self):
        for name, ec in self.curves.items():
            with self.subTest(curve=name):
                ciphertext = ec.encrypt(b'for Bob only', self.keys[name].public)
                with self.assertRaises(InvalidTag):
                    ec.decrypt(ciphertext, ec.generate_key_pair())

    def test_a_changed_ciphertext_is_rejected(self):
        ec, keys = self.curves['P-256'], self.keys['P-256']
        ciphertext = ec.encrypt(b'do not change me', keys.public)
        r_size = ec.signature_size  # R is sent as x || y
        for position in (r_size, r_size + 20, len(ciphertext) - 1):  # the tag, the IV, the last ciphertext byte
            with self.subTest(position=position):
                changed = bytearray(ciphertext)
                changed[position] ^= 1
                with self.assertRaises(InvalidTag):
                    ec.decrypt(bytes(changed), keys)

    def test_an_r_off_the_curve_is_rejected_before_it_is_used(self):
        '''Multiplying the private key by a point off the curve leaks it (the invalid-curve attack).'''
        ec, keys = self.curves['P-256'], self.keys['P-256']
        ciphertext = bytearray(ec.encrypt(b'hello', keys.public))
        ciphertext[ec.byte_point_length - 1] ^= 1  # last byte of R's x: R is now (almost surely) off the curve
        x = int.from_bytes(ciphertext[:ec.byte_point_length], 'big')
        y = int.from_bytes(ciphertext[ec.byte_point_length:ec.signature_size], 'big')
        with self.assertRaises(ValueError, msg='a Point off the curve was allowed'):
            Point(x, y, ec)
        with self.assertRaises(ValueError):
            ec.decrypt(bytes(ciphertext), keys)


if __name__ == '__main__':
    unittest.main()
