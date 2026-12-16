'''Checks crypto/elliptic_curves.py against NIST's test vectors: elliptic curve Diffie-Hellman (CAVP's
ECC CDH primitive tests) and ECDSA signature verification (ACVP's FIPS 186-5 sigVer tests), on every
curve the app supports. Run from the project root:
    ./venv/bin/python -m unittest tests.test_elliptic_curves_nist'''

# Python Imports
import hashlib
import re
import unittest
from unittest import mock

# Local Imports
from crypto.ec.elliptic_curves import EllipticCurve, Point
from protocol import Protocol
from tests.known_answers import KnownAnswerTestCase, load_json, open_text, vector_path

# ACVP's hash names, for the hashes hashlib has. The sigVer file also has SHA2-512/256 and SHAKE groups,
# which the app's ECDSA (a hashlib hash over the whole message) can't express, so those are left out
HASHES: dict[str, str] = {'SHA2-256': 'sha256', 'SHA2-512': 'sha512', 'SHA3-256': 'sha3_256', 'SHA3-512': 'sha3_512'}


def read_cdh_vectors() -> dict[str, list[dict[str, int]]]:
    '''KAS_ECC_CDH_PrimitiveTest.txt: {curve: [{'QCAVSx': ..., 'dIUT': ..., 'ZIUT': ...}, ...]}'''
    curves: dict[str, list[dict[str, int]]] = {}
    current: list[dict[str, int]] = []
    with open_text(vector_path('ecc', 'KAS_ECC_CDH_PrimitiveTest.txt')) as file:
        for line in file:
            if heading := re.match(r'\[(.+)\]', line):
                current = curves.setdefault(heading.group(1), [])
            elif ' = ' in line:
                name, value = (part.strip() for part in line.split(' = ', 1))
                if name == 'COUNT':
                    current.append({})
                else:
                    current[-1][name] = int(value, 16)
    return curves


class TestEllipticCurveDiffieHellman(KnownAnswerTestCase):
    '''Their public key times our private key gives the shared secret: the x coordinate of the result.'''

    def test_shared_secrets(self):
        vectors = read_cdh_vectors()
        for curve in Protocol.SUPPORTED_CURVES:
            with self.subTest(curve=curve):
                ec = EllipticCurve(curve)

                def check(case, ec=ec):
                    point = Point(case['QCAVSx'], case['QCAVSy'], ec)
                    shared = case['dIUT'] * point
                    self.assertEqual(shared.x, case['ZIUT'], 'wrong shared secret')

                self.check_cases(vectors[curve], check, name=lambda case, curve=curve: f"{curve} case {vectors[curve].index(case)}")

    def test_public_keys(self):
        vectors = read_cdh_vectors()
        for curve in Protocol.SUPPORTED_CURVES:
            with self.subTest(curve=curve):
                ec = EllipticCurve(curve)

                def check(case, ec=ec):
                    self.assertEqual(case['dIUT'] * ec.G, Point(case['QIUTx'], case['QIUTy'], ec), 'wrong public key')
                    self.assertTrue(ec.is_point_on_curve(Point(case['QCAVSx'], case['QCAVSy'], ec)), 'their key is on the curve')

                self.check_cases(vectors[curve], check, name=lambda case, curve=curve: f"{curve} case {vectors[curve].index(case)}")


class TestEcdsaVerification(KnownAnswerTestCase):
    '''Each group has one valid signature and some made invalid (a changed message, key, r or s, or s = 0).
    verify() must accept exactly the valid ones.'''

    def test_signature_verification(self):
        groups = [group for group in load_json('ecc', 'ECDSA-SigVer-FIPS186-5.json')['testGroups']
                  if group['curve'] in Protocol.SUPPORTED_CURVES and group['hashAlg'] in HASHES]
        for group in groups:
            with self.subTest(curve=group['curve'], hash=group['hashAlg']):
                ec = EllipticCurve(group['curve'])

                def check(case, ec=ec, group=group):
                    signature = (int(case['r'], 16).to_bytes(ec.byte_point_length, 'big')
                                 + int(case['s'], 16).to_bytes(ec.byte_point_length, 'big'))
                    public_key = Point(int(case['qx'], 16), int(case['qy'], 16), ec)
                    with mock.patch.object(ec, 'hash', getattr(hashlib, HASHES[group['hashAlg']])):
                        accepted = ec.verify(signature, bytes.fromhex(case['message']), public_key)
                    self.assertEqual(accepted, case['testPassed'], f"reason: {case['reason']}")

                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")


if __name__ == '__main__':
    unittest.main()
