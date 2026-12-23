'''Tests for crypto/kdf.py: HKDF against known answers, and PQXDH's and the Double Ratchet's KDFs built as
their specifications give. Run from the project root: ./venv/bin/python -m unittest tests.test_kdf'''

# Python Imports
import hmac
import unittest

# Local Imports
from crypto import kdf

IKM_22 = bytes([0x0b] * 22)


class TestHkdf(unittest.TestCase):

    def test_rfc_5869_sha_256(self):
        # RFC 5869, appendix A, test cases 1 and 3
        self.assertEqual(kdf.hkdf_extract(bytes(range(13)), IKM_22, 'sha256').hex(),
                         '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5')
        self.assertEqual(kdf.hkdf(bytes(range(13)), IKM_22, bytes(range(0xf0, 0xfa)), 42, 'sha256').hex(),
                         '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865')
        self.assertEqual(kdf.hkdf(b'', IKM_22, b'', 42, 'sha256').hex(),
                         '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8')

    def test_sha_512(self):
        # Made with OpenSSL 3.6.1: openssl kdf -keylen L -kdfopt digest:SHA512 -kdfopt hexkey:... HKDF
        cases = [
            (IKM_22, bytes(range(13)), bytes(range(0xf0, 0xfa)), 42,
             '832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb'),
            (IKM_22, b'', b'', 42,  # no salt: HashLen zero bytes
             'f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac'),
            (bytes(range(80)), bytes(range(96, 176)), bytes(range(176, 256)), 82,  # two blocks of output
             ('ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1b695b48cbd1c8388441137b3ce28f16a'
              'a64ba33ba466b24df6cfcb021ecff235f6a2056ce3af1de44d572097a8505d9e7a93')),
        ]
        for ikm, salt, info, length, expected in cases:
            with self.subTest(length=length, salt=len(salt)):
                self.assertEqual(kdf.hkdf(salt, ikm, info, length).hex(), expected)

    def test_output_lengths(self):
        self.assertEqual(len(kdf.hkdf(b'salt', b'ikm', b'info', 1)), 1)
        self.assertEqual(len(kdf.hkdf(b'salt', b'ikm', b'info', 255 * 64)), 255 * 64)
        for length in (0, 255 * 64 + 1):
            with self.subTest(length=length), self.assertRaises(ValueError):
                kdf.hkdf(b'salt', b'ikm', b'info', length)


class TestPqxdhKdf(unittest.TestCase):

    def test_info_names_the_curve_hash_and_kem(self):
        self.assertEqual(kdf.pqxdh_info('P-521', 'ML-KEM-1024+HQC-5'), b'SecureMessenger_P-521_SHA-512_ML-KEM-1024+HQC-5')

    def test_f(self):
        # The spec's values for its two curves; otherwise the field size, in bytes
        self.assertEqual(kdf.pqxdh_f('X25519', 32), b'\xff' * 32)
        self.assertEqual(kdf.pqxdh_f('X448', 56), b'\xff' * 57)
        for curve_name, field_size in (('P-224', 28), ('P-256', 32), ('P-384', 48), ('P-521', 66)):
            with self.subTest(curve_name):
                self.assertEqual(kdf.pqxdh_f(curve_name, field_size), b'\xff' * field_size)

    def test_kdf_is_hkdf_with_f_zero_salt_and_info(self):
        km = bytes(range(200))
        expected = kdf.hkdf(bytes(64), b'\xff' * 66 + km, b'SecureMessenger_P-521_SHA-512_ML-KEM-1024+HQC-5', 32)
        self.assertEqual(kdf.pqxdh_kdf('P-521', 66, 'ML-KEM-1024+HQC-5', km), expected)

    def test_parameters_change_the_secret(self):
        km = bytes(range(200))
        secret = kdf.pqxdh_kdf('P-521', 66, 'ML-KEM-1024+HQC-5', km)
        for other in (('P-384', 48, 'ML-KEM-1024+HQC-5'), ('P-521', 66, 'ML-KEM-768+HQC-3')):
            with self.subTest(other):
                self.assertNotEqual(kdf.pqxdh_kdf(*other, km), secret)


class TestRatchetKdfs(unittest.TestCase):

    def test_kdf_rk(self):
        root_key, chain_key = kdf.kdf_rk(bytes(32), b'dh output', b'info')
        self.assertEqual(root_key + chain_key, kdf.hkdf(bytes(32), b'dh output', b'info', 64))
        self.assertEqual((len(root_key), len(chain_key)), (32, 32))

    def test_kdf_ck(self):
        chain_key = bytes(range(32))
        next_chain_key, message_key = kdf.kdf_ck(chain_key)
        self.assertEqual(message_key, hmac.digest(chain_key, b'\x01', 'sha512')[:32])
        self.assertEqual(next_chain_key, hmac.digest(chain_key, b'\x02', 'sha512')[:32])
        self.assertNotEqual(next_chain_key, message_key)

    def test_ratchet_info(self):
        self.assertEqual(kdf.ratchet_info('P-256'), b'SecureMessenger_P-256_SHA-512_DoubleRatchet')


if __name__ == '__main__':
    unittest.main()
