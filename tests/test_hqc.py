'''Tests for HQC (crypto/hqc), roughly in the order the files are best written in.

Three kinds of official test vectors, from the HQC team's reference code v5.1.0 (tests/vectors/hqc):
    - intermediates_values: one key generation, encapsulation and decapsulation per parameter set,
      with the value of almost every variable along the way. Most building blocks are checked
      against these, so a mistake shows up where it's made, not only at the end.
    - rs.tv: Reed-Solomon encoding and every step of decoding, with errors of different kinds.
    - PQCkemKAT_32.rsp: NIST-style known answers (keys, ciphertexts and shared keys) for 100 seeds each.
      Each seed drives NIST's random number generator (tests.known_answers.NistDrbg), which gives
      seed_KEM, then m, then the salt.
Tests of anything not written yet are skipped. Run from the project root:
    ./venv/bin/python -m unittest tests.test_hqc -v
By default only the first 10 cases of each big file run: KNOWN_ANSWERS=all runs every one.'''

# Python Imports
import random
import unittest

# Local Imports
from crypto.hqc import (
    code,
    gf,
    hashes,
    kem,
    pke,
    polynomials,
    reed_muller,
    reed_solomon,
    sampling,
)
from crypto.hqc.parameters import PARAMETER_SETS, ParameterSet
from tests.known_answers import (
    KnownAnswerTestCase,
    NistDrbg,
    little_endian_int,
    read_hqc_intermediates,
    read_reed_solomon_vectors,
    read_rsp,
    sample_size,
    vector_path,
)

RANDOM = random.Random(207)

# Known-answer cases of the whole KEM to run by default, per parameter set: each one is a keygen, an encaps
# and a decaps, about a second for HQC-5. KNOWN_ANSWERS=all (or a number) overrides it.
KEM_SAMPLE: int = 3

# The generator polynomial of each parameter set's Reed-Solomon code, lowest degree first (RS_POLY_COEFS
# in the reference code's parameters.h)
GENERATOR_POLYNOMIALS: dict[str, list[int]] = {
    'HQC-1': [74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113, 104, 184,
              197, 111, 89, 81, 156, 71, 128, 217, 1],
    'HQC-3': [56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231, 1, 144, 201,
              71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1],
    'HQC-5': [35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164, 117, 103,
              184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213, 238, 15, 150, 59,
              28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1],
}

# Reed-Solomon scenarios with more errors than the code can correct: only the syndromes are checked for
# these, since what a decoder gives back then depends on how it's written
UNCORRECTABLE: set[str] = {'exceeds_t1_errors_any_position', 'full_codeword_corruption'}


def folder(params: ParameterSet) -> str:
    return params.name.lower()  # 'hqc-1'


def intermediates(params: ParameterSet) -> dict[str, dict[str, str]]:
    return read_hqc_intermediates(vector_path('hqc', folder(params), 'intermediates_values.gz'))


def weight(v: int) -> int:
    return v.bit_count()


def positions(v: int) -> set[int]:
    '''Where v's 1s are (its support).'''
    found: set[int] = set()
    while v:
        lowest = v & -v
        found.add(lowest.bit_length() - 1)
        v ^= lowest
    return found


class HqcTestCase(KnownAnswerTestCase):

    def assertVectorsEqual(self, got, expected, names: str) -> None:
        '''Compares vectors (ints), or tuples of them. assertEqual can't print a mismatch: Python refuses to
        turn ints this big into text. This says how they differ instead.'''
        got_all, expected_all = (got, expected) if isinstance(expected, tuple) else ((got,), (expected,))
        self.assertIsInstance(got_all, tuple, f'expected a tuple ({names})')
        self.assertEqual(len(got_all), len(expected_all), f'expected {len(expected_all)} values ({names})')
        for name, value, want in zip(names.split(', '), got_all, expected_all, strict=True):
            if not isinstance(value, int):
                self.fail(f'{name} should be an int (bit i is coordinate i), not {type(value).__name__}')
            if value != want:
                difference = value ^ want
                self.fail(f'{name} is wrong: it has {weight(value)} 1s (expected {weight(want)}), and the first bit '
                          f'that differs is bit {(difference & -difference).bit_length() - 1}')

    def for_each_parameter_set(self, check) -> None:
        '''check(params, values) for each parameter set, with its intermediate values.'''
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                self.call(check, params, intermediates(params))


#########################################################################################
# BUILDING BLOCKS
class TestParameters(unittest.TestCase):

    def test_sizes_match_the_known_answers(self):
        for params in PARAMETER_SETS.values():
            case = read_rsp(vector_path('hqc', folder(params), 'PQCkemKAT_32.rsp.gz'), limit=1)[0]
            self.assertEqual(params.encapsulation_key_size, len(case['pk']) // 2, params.name)
            self.assertEqual(params.decapsulation_key_size, len(case['sk']) // 2, params.name)
            self.assertEqual(params.ciphertext_size, len(case['ct']) // 2, params.name)

    def test_rejection_thresholds_match_the_reference_code(self):
        thresholds = {name: params.rejection_threshold for name, params in PARAMETER_SETS.items()}
        self.assertEqual(thresholds, {'HQC-1': 16767881, 'HQC-3': 16742417, 'HQC-5': 16772367})


class TestHashes(HqcTestCase):

    def test_i_gives_the_two_seeds(self):
        def check(params, values):
            keygen = values['KEYGEN']
            self.assertEqual(hashes.hash_i(bytes.fromhex(keygen['seed_pke'])),
                             (bytes.fromhex(keygen['seed_dk']), bytes.fromhex(keygen['seed_ek'])))
        self.for_each_parameter_set(check)

    def test_h_and_g(self):
        def check(params, values):
            encaps = values['ENCAPS']
            hash_ek = hashes.hash_h(bytes.fromhex(encaps['ek_kem']))
            self.assertEqual(hash_ek.hex(), encaps['H(ek_kem)'])
            self.assertEqual(hashes.hash_g(hash_ek, bytes.fromhex(encaps['m']), bytes.fromhex(encaps['salt'])),
                             (bytes.fromhex(encaps['K']), bytes.fromhex(encaps['theta'])))
        self.for_each_parameter_set(check)

    def test_j_gives_the_rejection_key(self):
        def check(params, values):
            decaps = values['DECAPS']
            c = bytes.fromhex(decaps['c_kem'])
            u, v = c[:params.vector_bytes], c[params.vector_bytes:params.vector_bytes + params.truncated_vector_bytes]
            key = hashes.hash_j(bytes.fromhex(decaps['H(ek_pke)']), bytes.fromhex(decaps['sigma']), u, v, c[-16:])
            self.assertEqual(key.hex(), decaps['K_bar'])
        self.for_each_parameter_set(check)

    def test_xof(self):
        import hashlib
        stream = self.call(hashes.xof, b'seed', 7)
        self.assertEqual(stream.squeeze(10) + stream.squeeze(300), hashlib.shake_256(b'seed\x07').digest(310))
        self.assertEqual(hashes.xof(b'seed').squeeze(5), hashlib.shake_256(b'seed').digest(5))


class TestPolynomials(HqcTestCase):

    def test_bytes(self):
        self.assertEqual(self.call(polynomials.to_bytes, 0b1_0000_0001, 3), bytes([1, 1, 0]))
        self.assertEqual(self.call(polynomials.from_bytes, bytes([0xFF, 0xFF]), 12), 0xFFF)  # bits past 12 dropped

    def test_mult64(self):
        def long_multiplication(a: int, b: int) -> int:
            result = 0
            for i in range(64):
                if (b >> i) & 1:
                    result ^= a << i
            return result
        top = (1 << 64) - 1
        pairs = [(0, 0), (top, top), (1, 1 << 63), (1 << 63, 1 << 63), (top, 1)]
        pairs += [(RANDOM.getrandbits(64), RANDOM.getrandbits(64)) for _ in range(2000)]
        for a, b in pairs:
            self.assertEqual(self.call(polynomials.mult64, a, b), long_multiplication(a, b), f'mult64({a:#x}, {b:#x})')

    def test_multiplying_wraps_round(self):
        params = PARAMETER_SETS['HQC-1']
        self.assertEqual(self.call(polynomials.multiply, 1 << (params.n - 1), 0b10, params), 1)  # X^(n-1) * X = X^n = 1
        a, b = RANDOM.getrandbits(params.n), RANDOM.getrandbits(params.n)
        self.assertVectorsEqual(polynomials.multiply(a, b, params), polynomials.multiply(b, a, params), 'a * b vs b * a')

    def test_s_is_x_plus_h_times_y(self):
        def check(params, values):
            keygen = values['KEYGEN']
            x, y, h, s = (little_endian_int(keygen[name]) for name in ('x', 'y', 'h', 's'))
            self.assertVectorsEqual(polynomials.multiply(h, y, params) ^ x, s, 'x + h * y')
        self.for_each_parameter_set(check)

    def test_truncate(self):
        def check(params, values):
            encaps = values['ENCAPS']
            s, r2, e = (little_endian_int(encaps[name]) for name in ('s', 'r2', 'e'))
            self.assertVectorsEqual(polynomials.truncate(polynomials.multiply(s, r2, params) ^ e, params),
                                    little_endian_int(encaps['Truncate(s.r2 + e)']), 'Truncate(s * r2 + e)')
        self.for_each_parameter_set(check)


class TestSampling(HqcTestCase):

    def test_random_vector(self):
        def check(params, values):
            keygen = values['KEYGEN']
            h = sampling.random_vector(hashes.xof(bytes.fromhex(keygen['seed_ek'])), params)
            self.assertVectorsEqual(h, little_endian_int(keygen['h']), 'h')
        self.for_each_parameter_set(check)

    def test_vector_from_support(self):
        self.assertEqual(self.call(sampling.vector_from_support, []), 0)
        self.assertEqual(sampling.vector_from_support([0, 9, 17668]), 1 | 1 << 9 | 1 << 17668)
        self.assertEqual(sampling.vector_from_support([9, 0]), 1 | 1 << 9, 'the order of the positions does not matter')

    def test_sample_support_1(self):
        def check(params, values):
            keygen = values['KEYGEN']
            stream = hashes.xof(bytes.fromhex(keygen['seed_dk']))
            for name in ('y', 'x'):  # y first, from the same stream
                support = sampling.sample_support_1(stream, params, params.omega)
                self.assertEqual(len(support), params.omega, f'the support of {name} has the wrong length')
                self.assertEqual(set(support), positions(little_endian_int(keygen[name])), f'the support of {name}')
        self.for_each_parameter_set(check)

    def test_sample_support_2(self):
        def check(params, values):
            encaps = values['ENCAPS']
            stream = hashes.xof(bytes.fromhex(encaps['theta']))
            for name, weight in (('r2', params.omega_r), ('e', params.omega_e), ('r1', params.omega_r)):  # in this order
                support = sampling.sample_support_2(stream, params, weight)
                self.assertEqual(len(support), weight, f'the support of {name} has the wrong length')
                self.assertEqual(set(support), positions(little_endian_int(encaps[name])), f'the support of {name}')
        self.for_each_parameter_set(check)

    def test_fixed_weight_by_rejection(self):
        def check(params, values):
            keygen = values['KEYGEN']
            stream = hashes.xof(bytes.fromhex(keygen['seed_dk']))
            y = sampling.fixed_weight_by_rejection(stream, params, params.omega)
            x = sampling.fixed_weight_by_rejection(stream, params, params.omega)
            self.assertVectorsEqual((y, x), (little_endian_int(keygen['y']), little_endian_int(keygen['x'])), 'y, x')
        self.for_each_parameter_set(check)

    def test_fixed_weight(self):
        def check(params, values):
            encaps = values['ENCAPS']
            stream = hashes.xof(bytes.fromhex(encaps['theta']))
            r2 = sampling.fixed_weight(stream, params, params.omega_r)
            e = sampling.fixed_weight(stream, params, params.omega_e)
            r1 = sampling.fixed_weight(stream, params, params.omega_r)
            self.assertVectorsEqual((r1, r2, e), tuple(little_endian_int(encaps[name]) for name in ('r1', 'r2', 'e')), 'r1, r2, e')
        self.for_each_parameter_set(check)


class TestGaloisField(KnownAnswerTestCase):

    def test_multiply(self):
        self.assertEqual(self.call(gf.multiply, 0x57, 0x83), 0xC1)  # FIPS 197's example: AES uses the same field
        self.assertEqual(gf.multiply(0x57, 0x13), 0xFE)
        self.assertEqual(gf.multiply(0, 0x57), 0)

    def test_inverse(self):
        for a in range(1, 256):
            self.assertEqual(gf.multiply(a, self.call(gf.inverse, a)), 1, f'inverse({a})')

    def test_power(self):
        self.assertEqual(self.call(gf.power, 0x57, 0), 1)
        self.assertEqual(gf.power(0x57, 2), gf.multiply(0x57, 0x57))
        for a in range(1, 256):
            self.assertEqual(gf.power(a, 255), 1)


class TestReedSolomon(KnownAnswerTestCase):

    def cases(self, params: ParameterSet):
        return read_reed_solomon_vectors(vector_path('hqc', folder(params), 'rs.tv.gz'), limit=sample_size())

    def for_each(self, check, correctable_only: bool = False) -> None:
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                cases = [case for case in self.cases(params) if not (correctable_only and case.scenario in UNCORRECTABLE)]
                self.check_cases(cases, lambda case, params=params: check(params, case.values))

    def test_generator_polynomial(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                self.assertEqual(self.call(reed_solomon.generator_polynomial, params), GENERATOR_POLYNOMIALS[params.name])

    def test_encode(self):
        self.for_each(lambda params, values: self.assertEqual(reed_solomon.encode(values['message'], params), values['codeword']))

    def test_syndromes(self):
        self.for_each(lambda params, values: self.assertEqual(
            reed_solomon.compute_syndromes(values['corrupted'], params), list(values['syndromes'])))

    def test_error_locator(self):
        self.for_each(lambda params, values: self.assertEqual(
            reed_solomon.compute_error_locator(list(values['syndromes']), params), list(values['sigma'])), correctable_only=True)

    def test_error_positions(self):
        self.for_each(lambda params, values: self.assertEqual(
            reed_solomon.compute_error_positions(list(values['sigma']), params), list(values['error_positions'])), correctable_only=True)

    def test_correct_errors(self):
        self.for_each(lambda params, values: self.assertEqual(
            reed_solomon.correct_errors(values['corrupted'], list(values['syndromes']), list(values['sigma']),
                                        list(values['error_positions']), params), values['decoded']), correctable_only=True)

    def test_decode(self):
        self.for_each(lambda params, values: self.assertEqual(reed_solomon.decode(values['corrupted'], params), values['decoded']),
                      correctable_only=True)


class TestReedMuller(HqcTestCase):

    def test_encode_symbol(self):
        rows = [bytes(reed_muller.RM_GENERATOR_MATRIX[16 * i:16 * i + 16]) for i in range(8)]
        self.assertEqual(self.call(reed_muller.encode_symbol, 0), bytes(16))
        for i in range(8):  # bit 7 - i picks row i
            self.assertEqual(reed_muller.encode_symbol(0x80 >> i), rows[i], f'encode_symbol({0x80 >> i:#04x})')
        for a, b in [(0x12, 0x34), (0xFF, 0x0F), (0xA5, 0x5A)]:  # the code is linear: XOR of messages, XOR of codewords
            self.assertEqual(reed_muller.encode_symbol(a ^ b),
                             bytes(x ^ y for x, y in zip(reed_muller.encode_symbol(a), reed_muller.encode_symbol(b), strict=True)))

    def test_expand_and_sum(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                block = bytearray(params.n2 // 8)
                block[0] = 0x80        # copy 0, byte 0, top bit: position 0
                block[16] = 0x80       # copy 1, the same position
                block[16 + 15] = 0x01  # copy 1, byte 15, bottom bit: position 127
                block[32 + 2] = 0x40   # copy 2, byte 2, second bit: position 17
                expected = [0] * 128
                expected[0], expected[127], expected[17] = 2, 1, 1
                self.assertEqual(self.call(reed_muller.expand_and_sum, bytes(block), params), expected)

    def test_hadamard(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                bit_sums = [RANDOM.randint(0, params.multiplicity) for _ in range(128)]
                copy = list(bit_sums)
                expected = [sum(bit_sums[x] * (-1) ** (i & x).bit_count() for x in range(128)) for i in range(128)]
                expected[0] -= 64 * params.multiplicity
                self.assertEqual(self.call(reed_muller.hadamard, bit_sums, params), expected)
                self.assertEqual(bit_sums, copy, "hadamard changed the list it was given")

    def test_find_peaks(self):
        coeffs = [0] * 128
        coeffs[5] = -7
        self.assertEqual(self.call(reed_muller.find_peaks, coeffs), 5, 'a negative peak gives the position')
        coeffs[5] = 7
        self.assertEqual(reed_muller.find_peaks(coeffs), 0x85, 'a positive peak sets the top bit')
        coeffs[9] = -7
        self.assertEqual(reed_muller.find_peaks(coeffs), 0x85, 'a tie goes to the first position')
        coeffs[9] = -8
        self.assertEqual(reed_muller.find_peaks(coeffs), 9, 'the largest magnitude wins, whatever its sign')

    def test_every_byte_decodes_from_a_clean_codeword(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                for byte in range(256):
                    block = self.call(reed_muller.encode_symbol, byte) * params.multiplicity
                    coeffs = self.call(reed_muller.hadamard, self.call(reed_muller.expand_and_sum, block, params), params)
                    self.assertEqual(self.call(reed_muller.find_peaks, coeffs), byte)

    def test_encode(self):
        def check(params, values):
            encaps = values['ENCAPS']
            self.assertBytesEqual(reed_muller.encode(bytes.fromhex(encaps['Reed-Solomon code word']), params),
                                  bytes.fromhex(encaps['Concatenated code word']), 'the Reed-Muller codeword')
        self.for_each_parameter_set(check)

    def test_decode(self):
        def check(params, values):
            decaps = values['DECAPS']
            decoded = reed_muller.decode(bytes.fromhex(decaps['v - Truncate(u.y)']), params)
            self.assertEqual(decoded.hex(), decaps['Reed-Muller decoding result (the input for the Reed-Solomon decoding algorithm)'])
        self.for_each_parameter_set(check)

    def test_corrects_noise(self):
        params = PARAMETER_SETS['HQC-1']
        symbols = RANDOM.randbytes(params.n1)
        noisy = bytearray(self.call(reed_muller.encode, symbols, params))
        for block in range(params.n1):  # flip 40 of each block's 384 bits
            for bit in RANDOM.sample(range(params.n2), 40):
                position = block * params.n2 + bit
                noisy[position // 8] ^= 1 << (position % 8)
        self.assertEqual(self.call(reed_muller.decode, bytes(noisy), params), symbols)


class TestConcatenatedCode(HqcTestCase):

    def test_encode(self):
        def check(params, values):
            encaps = values['ENCAPS']
            self.assertVectorsEqual(code.encode(bytes.fromhex(encaps['m']), params), little_endian_int(encaps['Concatenated code word']),
                                    'the concatenated codeword')
        self.for_each_parameter_set(check)

    def test_decode(self):
        def check(params, values):
            decaps = values['DECAPS']
            self.assertEqual(code.decode(little_endian_int(decaps['v - Truncate(u.y)']), params).hex(), decaps['m_prime'])
        self.for_each_parameter_set(check)


#########################################################################################
# HQC-PKE AND HQC-KEM
class TestPke(HqcTestCase):

    def test_keygen(self):
        def check(params, values):
            keygen = values['KEYGEN']
            seed_dk, seed_ek = bytes.fromhex(keygen['seed_dk']), bytes.fromhex(keygen['seed_ek'])
            self.assertVectorsEqual(pke.secret_vectors(params, seed_dk), (little_endian_int(keygen['y']), little_endian_int(keygen['x'])), 'y, x')
            self.assertVectorsEqual(pke.public_vector_h(params, seed_ek), little_endian_int(keygen['h']), 'h')
            self.assertEqual(pke.keygen(params, bytes.fromhex(keygen['seed_pke'])),
                             (bytes.fromhex(keygen['ek_pke']), bytes.fromhex(keygen['dk_pke'])))
        self.for_each_parameter_set(check)

    def test_encrypt(self):
        def check(params, values):
            encaps = values['ENCAPS']
            theta = bytes.fromhex(encaps['theta'])
            self.assertVectorsEqual(pke.encryption_vectors(params, theta),
                                    tuple(little_endian_int(encaps[name]) for name in ('r1', 'r2', 'e')), 'r1, r2, e')
            self.assertVectorsEqual(pke.encrypt(params, bytes.fromhex(encaps['ek_kem']), bytes.fromhex(encaps['m']), theta),
                                    (little_endian_int(encaps['u']), little_endian_int(encaps['v'])), 'u, v')
        self.for_each_parameter_set(check)

    def test_decrypt(self):
        def check(params, values):
            decaps = values['DECAPS']
            message = pke.decrypt(params, bytes.fromhex(decaps['dk_pke']), little_endian_int(decaps['u']), little_endian_int(decaps['v']))
            self.assertEqual(message.hex(), decaps['m_prime'])
        self.for_each_parameter_set(check)


class TestKem(HqcTestCase):

    def known_answers(self, params: ParameterSet) -> list[dict[str, str]]:
        return read_rsp(vector_path('hqc', folder(params), 'PQCkemKAT_32.rsp.gz'), limit=sample_size(default=KEM_SAMPLE))

    def test_expand_decapsulation_key(self):
        def check(params, values):
            decaps = values['DECAPS']
            self.assertEqual(kem.expand_decapsulation_key(params, bytes.fromhex(decaps['seed_kem'])),
                             (bytes.fromhex(decaps['seed_pke']), bytes.fromhex(decaps['sigma'])))
        self.for_each_parameter_set(check)

    def test_known_answers(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                def check(case, params=params):
                    drbg = NistDrbg(bytes.fromhex(case['seed']))
                    seed_kem = drbg.random_bytes(32)  # the order hqc_kem_keygen and hqc_kem_encaps ask for them
                    ek, dk = kem.keygen_internal(params, seed_kem)
                    self.assertBytesEqual(ek, bytes.fromhex(case['pk']), 'ek')
                    self.assertBytesEqual(dk, bytes.fromhex(case['sk']), 'dk')
                    m, salt = drbg.random_bytes(params.k), drbg.random_bytes(16)
                    key, ciphertext = kem.encaps_internal(params, ek, m, salt)
                    self.assertBytesEqual(ciphertext, bytes.fromhex(case['ct']), 'ciphertext')
                    self.assertEqual(key, bytes.fromhex(case['ss']), 'shared key')
                    self.assertEqual(kem.decaps(params, dk, ciphertext), key, 'decapsulated key')
                self.check_cases(self.known_answers(params), check, name=lambda case: f"count {case['count']}")

    def test_a_changed_ciphertext_gives_the_rejection_key(self):
        params = PARAMETER_SETS['HQC-1']
        case = self.known_answers(params)[0]
        dk, ciphertext = bytes.fromhex(case['sk']), bytearray.fromhex(case['ct'])
        ciphertext[-1] ^= 1  # a changed salt
        _, sigma = self.call(kem.expand_decapsulation_key, params, dk)
        u = bytes(ciphertext[:params.vector_bytes])
        v = bytes(ciphertext[params.vector_bytes:params.vector_bytes + params.truncated_vector_bytes])
        rejection = self.call(hashes.hash_j, hashes.hash_h(bytes.fromhex(case['pk'])), sigma, u, v, bytes(ciphertext[-16:]))
        self.assertEqual(self.call(kem.decaps, params, dk, bytes(ciphertext)), rejection)

    def test_both_sides_get_the_same_key(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                ek, dk = self.call(kem.keygen, params)
                key, ciphertext = self.call(kem.encaps, params, ek)
                self.assertEqual(self.call(kem.decaps, params, dk, ciphertext), key)


if __name__ == '__main__':
    unittest.main()
