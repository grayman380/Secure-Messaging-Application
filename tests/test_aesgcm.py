# Python Imports
import ctypes
import os
import unittest

# Local Imports
from crypto.aes.aes import (
    InvalidKeyLength,
    InvalidTag,
    aes_decrypt,
    aes_encrypt,
    generate_new_aes_key,
    seperate_tag_and_iv_from_ciphertext,
)

PROJECT_ROOT: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestAESGCM(unittest.TestCase):

    def setUp(self) -> None:
        self.aes_algorithm = ctypes.CDLL(os.path.join(PROJECT_ROOT, 'crypto', 'aes', 'aes_algorithm.so'))
        args = (
            [ctypes.POINTER(ctypes.c_char)] * 4 +
            [ctypes.c_int, ctypes.c_long, ctypes.c_int, ctypes.c_int] +
            [ctypes.POINTER(ctypes.c_char)] * 2
        )
        self.aes_algorithm.aesGCMEncrypt.argtypes = args
        self.aes_algorithm.aesGCMDecrypt.argtypes = args
        return super().setUp()

    def tearDown(self) -> None:
        return super().tearDown()

    def initialise_ctypes_arrays(self, key: bytes, plaintext: bytes, iv: bytes, aad: bytes):
        return (
            (ctypes.c_char * len(plaintext))(*plaintext),
            (ctypes.c_char * len(key))(*key),
            (ctypes.c_char * len(iv))(*iv),
            (ctypes.c_char * len(aad))(*aad),
            (ctypes.c_char * 16)(),
            (ctypes.c_char * len(plaintext))()
        )

    def seperate_tag_and_iv(self, data: bytes) -> tuple[bytes, bytes, bytes]:
        return data[:16], data[16:28], data[28:]

    def test_aesgcm_case1(self):
        key = bytes.fromhex('00000000000000000000000000000000')
        plaintext = bytes.fromhex('')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('000000000000000000000000')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '')
        self.assertEqual(tag.hex(), '58e2fccefa7e3061367f1d57a4e7455a')

    def test_aesgcm_case2(self):
        key = bytes.fromhex('00000000000000000000000000000000')
        plaintext = bytes.fromhex('00000000000000000000000000000000')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('000000000000000000000000')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '0388dace60b6a392f328c2b971b2fe78')
        self.assertEqual(tag.hex(), 'ab6e47d42cec13bdf53a67b21257bddf')

    def test_aesgcm_case3(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('cafebabefacedbaddecaf888')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985')
        self.assertEqual(tag.hex(), '4d5c2af327cd64a62cf35abd2ba6fab4')

    def test_aesgcm_case4(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('cafebabefacedbaddecaf888')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091')
        self.assertEqual(tag, bytes.fromhex('5bc94fbc3221a5db94fae95ae7121a47'))

    def test_aesgcm_case5(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('cafebabefacedbad')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598')
        self.assertEqual(tag.hex(), '3612d2e79e3b0785561be14aaca2fccb')

    def test_aesgcm_case6(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5')
        self.assertEqual(tag.hex(), '619cc5aefffe0bfa462af43c1699d050')

    def test_aesgcm_case7(self):
        key = bytes.fromhex('000000000000000000000000000000000000000000000000')
        plaintext = bytes.fromhex('')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('000000000000000000000000')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '')
        self.assertEqual(tag.hex(), 'cd33b28ac773f74ba00ed1f312572435')

    def test_aesgcm_case8(self):
        key = bytes.fromhex('000000000000000000000000000000000000000000000000')
        plaintext = bytes.fromhex('00000000000000000000000000000000')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('000000000000000000000000')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '98e7247c07f0fe411c267e4384b0f600')
        self.assertEqual(tag.hex(), '2ff58d80033927ab8ef4d4587514f0fb')

    def test_aesgcm_case9(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('cafebabefacedbaddecaf888')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256')
        self.assertEqual(tag.hex(), '9924a7c8587336bfb118024db8674a14')

    def test_aesgcm_case_10(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('cafebabefacedbaddecaf888')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710')
        self.assertEqual(tag.hex(), '2519498e80f1478f37ba55bd6d27618c')

    def test_aesgcm_case_11(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('cafebabefacedbad')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '0f10f599ae14a154ed24b36e25324db8c566632ef2bbb34f8347280fc4507057fddc29df9a471f75c66541d4d4dad1c9e93a19a58e8b473fa0f062f7')
        self.assertEqual(tag.hex(), '65dcc57fcf623a24094fcca40d3533f8')

    def test_aesgcm_case_12(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), 'd27e88681ce3243c4830165a8fdcf9ff1de9a1d8e6b447ef6ef7b79828666e4581e79012af34ddd9e2f037589b292db3e67c036745fa22e7e9b7373b')
        self.assertEqual(tag.hex(), 'dcf566ff291c25bbb8568fc3d376a6d9')

    def test_aesgcm_case_13(self):
        key = bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000000')
        plaintext = bytes.fromhex('')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('000000000000000000000000')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '')
        self.assertEqual(tag.hex(), '530f8afbc74536b9a963b4f1c4cb738b')

    def test_aesgcm_case_14(self):
        key = bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000000')
        plaintext = bytes.fromhex('00000000000000000000000000000000')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('000000000000000000000000')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), 'cea7403d4d606b6e074ec5d3baf39d18')
        self.assertEqual(tag.hex(), 'd0d1c8a799996bf0265b98b5d48ab919')

    def test_aesgcm_case_15(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255')
        aad = bytes.fromhex('')
        iv = bytes.fromhex('cafebabefacedbaddecaf888')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad')
        self.assertEqual(tag.hex(), 'b094dac5d93471bdec1a502270e3cc6c')

    def test_aesgcm_case_16(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('cafebabefacedbaddecaf888')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662')
        self.assertEqual(tag.hex(), '76fc6ece0f4e1768cddf8853bb2d551b')

    def test_aesgcm_case_17(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('cafebabefacedbad')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), 'c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f')
        self.assertEqual(tag.hex(), '3a337dbf46a792c45e454913fe2ea8f2')

    def test_aesgcm_case_18(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308')
        plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        iv = bytes.fromhex('9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b')

        encrypted_data = aes_encrypt(plaintext, key, aad, iv)
        tag, iv, ciphertext = seperate_tag_and_iv_from_ciphertext(encrypted_data)

        self.assertEqual(ciphertext.hex(), '5a8def2f0c9e53f1f75d7853659e2a20eeb2b22aafde6419a058ab4f6f746bf40fc0c3b780f244452da3ebf1c5d82cdea2418997200ef82e44ae7e3f')
        self.assertEqual(tag.hex(), 'a44a8266ee1c8eb0c8b5d4cf5ae9f19a')


class TestErrors(unittest.TestCase):

    def test_changed_data_or_the_wrong_key_raises_invalid_tag(self):
        key = generate_new_aes_key()
        encrypted = aes_encrypt(b'hello', key, aad=b'header')
        self.assertEqual(aes_decrypt(encrypted, key, aad=b'header'), b'hello')
        for name, data, decrypt_key, aad in [
                ('a flipped bit', encrypted[:-1] + bytes([encrypted[-1] ^ 1]), key, b'header'),
                ('a changed tag', bytes([encrypted[0] ^ 1]) + encrypted[1:], key, b'header'),
                ('different associated data', encrypted, key, b'other'),
                ('the wrong key', encrypted, generate_new_aes_key(), b'header')]:
            with self.subTest(name), self.assertRaises(InvalidTag):
                aes_decrypt(data, decrypt_key, aad=aad)

    def test_invalid_key_sizes_raise_invalid_key_length_error(self):
        with self.assertRaises(InvalidKeyLength):
            aes_encrypt(b'hello', bytes(20))
        with self.assertRaises(InvalidKeyLength):
            generate_new_aes_key(100)


if __name__ == '__main__':
    import os
    os.system('clear')

    unittest.main(verbosity=3)
