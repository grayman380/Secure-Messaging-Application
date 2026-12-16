'''Tests for ML-KEM (crypto/ml_kem), roughly in the order the files are best written in.

The building blocks have no official test vectors, so they're checked against their definitions in
FIPS 203 and against slow but obviously correct versions. Key generation, encapsulation, decapsulation
and the key checks are checked against NIST's ACVP vectors (tests/vectors/ml_kem). Tests of anything
not written yet are skipped. Run from the project root:
    ./venv/bin/python -m unittest tests.test_ml_kem -v'''

# Python Imports
import contextlib
import functools
import hashlib
import random
import sys
import unittest
from dataclasses import dataclass, field
from fractions import Fraction
from unittest import mock

# Local Imports
from crypto.ml_kem import (
    encoding,
    hashes,
    k_pke,
    kem,
    polynomials,
    sampling,
)
from crypto.ml_kem.parameters import ML_KEM_1024, PARAMETER_SETS, ZETA, N, Q
from crypto.shake_stream import ShakeStream
from tests.known_answers import (
    KnownAnswerTestCase,
    load_json,
    read_ml_kem_intermediates,
    vector_path,
)

RANDOM = random.Random(203)  # the same "random" test inputs every run, so a failure can be repeated


def as_lists(value):
    '''A polynomial, vector or matrix as plain lists of ints, whatever holds it: a list, a tuple, or a class
    of your own that can be iterated over (with __iter__, or __len__ and __getitem__). Ints, bytes and
    anything that can't be iterated over come back unchanged, so a comparison with them fails clearly.'''
    if isinstance(value, (int, bytes, bytearray, str)):
        return value
    try:
        items = list(value)
    except TypeError:
        return value
    return [as_lists(item) for item in items]


def random_polynomial() -> list[int]:
    return [RANDOM.randrange(Q) for _ in range(N)]


def multiply_slowly(f: list[int], g: list[int]) -> list[int]:
    '''f * g in Z_q[X]/(X^256 + 1), the long way: X^256 = -1, so terms past X^255 wrap round negated.'''
    product = [0] * N
    for i in range(N):
        for j in range(N):
            sign = 1 if i + j < N else -1
            product[(i + j) % N] = (product[(i + j) % N] + sign * f[i] * g[j]) % Q
    return product


def ntt_slowly(f: list[int]) -> list[int]:
    '''The NTT from its definition (FIPS 203, Section 4.3), not Algorithm 9: X^256 + 1 splits into the
    128 factors X^2 - gamma_i, with gamma_i = ZETA^(2 * BitRev7(i) + 1), and slots 2i and 2i + 1 of the
    NTT representation are f mod (X^2 - gamma_i). Since X^2 = gamma_i there, the even coefficients of f
    add up to the first of the pair, and the odd ones to the second, each times a power of gamma_i.'''
    f_hat = []
    for i in range(N // 2):
        gamma = pow(ZETA, 2 * int(f'{i:07b}'[::-1], 2) + 1, Q)
        f_hat.append(sum(f[2 * k] * pow(gamma, k, Q) for k in range(N // 2)) % Q)
        f_hat.append(sum(f[2 * k + 1] * pow(gamma, k, Q) for k in range(N // 2)) % Q)
    return f_hat


def multiply_in_ntt_domain(f_hat: list[int], g_hat: list[int]) -> list[int]:
    '''Multiplying in the NTT representation, from the same definition as ntt_slowly: in slot i,
    (a0 + a1 X)(b0 + b1 X) mod (X^2 - gamma_i), so the tests don't depend on the code they're testing.'''
    product = []
    for i in range(N // 2):
        gamma = pow(ZETA, 2 * int(f'{i:07b}'[::-1], 2) + 1, Q)
        a0, a1, b0, b1 = f_hat[2 * i], f_hat[2 * i + 1], g_hat[2 * i], g_hat[2 * i + 1]
        product += [(a0 * b0 + a1 * b1 * gamma) % Q, (a0 * b1 + a1 * b0) % Q]
    return product


def sum_polynomials(polynomials: list[list[int]]) -> list[int]:
    return [sum(coefficients) % Q for coefficients in zip(*polynomials, strict=True)]


def vector_groups(file: str, function: str | None = None) -> list[dict]:
    groups = load_json('ml_kem', file)['testGroups']
    return [group for group in groups if function is None or group.get('function') == function]


#########################################################################################
# BUILDING BLOCKS
class TestHashes(KnownAnswerTestCase):

    def test_h_j_and_g(self):
        data = bytes(range(64))
        self.assertEqual(self.call(hashes.h, data), hashlib.sha3_256(data).digest())
        self.assertEqual(self.call(hashes.j, data), hashlib.shake_256(data).digest(32))
        digest = hashlib.sha3_512(data).digest()
        self.assertEqual(self.call(hashes.g, data), (digest[:32], digest[32:]))

    def test_prf(self):
        seed = bytes(range(32))
        for eta in (2, 3):
            self.assertEqual(self.call(hashes.prf, eta, seed, 7), hashlib.shake_256(seed + bytes([7])).digest(64 * eta))

    def test_xof(self):
        rho = bytes(range(32))
        stream = self.call(hashes.xof, rho, 1, 2)
        self.assertEqual(stream.squeeze(3) + stream.squeeze(500), hashlib.shake_128(rho + bytes([1, 2])).digest(503))


class TestEncoding(KnownAnswerTestCase):

    def test_bits_and_bytes(self):
        self.assertEqual(self.call(encoding.bits_to_bytes, [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1]), bytes([1, 0x82]))
        self.assertEqual(as_lists(self.call(encoding.bytes_to_bits, bytes([1, 0x82]))), [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1])
        data = RANDOM.randbytes(64)
        self.assertEqual(encoding.bits_to_bytes(encoding.bytes_to_bits(data)), data)

    def test_byte_encode_then_decode(self):
        for d in range(1, 13):
            with self.subTest(d=d):
                f = [RANDOM.randrange(2 ** d if d < 12 else Q) for _ in range(N)]
                encoded = self.call(encoding.byte_encode, f, d)
                self.assertEqual(len(encoded), 32 * d)
                self.assertEqual(as_lists(self.call(encoding.byte_decode, encoded, d)), f)

    def test_byte_encode_packs_the_lowest_bits_first(self):
        self.assertEqual(self.call(encoding.byte_encode, [1] + [0] * 255, 1), bytes([1]) + bytes(31))
        self.assertEqual(self.call(encoding.byte_encode, [0, 1] + [0] * 254, 12), bytes([0, 0x10, 0]) + bytes(381))

    def test_byte_decode_12_reduces_mod_q(self):
        too_big = bytes([0xFF, 0x0F]) + bytes(382)  # the first 12-bit value is 4095, more than Q
        self.assertEqual(as_lists(encoding.byte_decode(too_big, 12))[0], 4095 % Q)

    def test_compress_and_decompress_match_their_definitions(self):
        for d in (1, 4, 5, 10, 11):
            with self.subTest(d=d):
                for x in range(Q):
                    expected = int(Fraction(2 ** d * x, Q) + Fraction(1, 2)) % 2 ** d  # round half up
                    self.assertEqual(self.call(encoding.compress, x, d), expected, f'Compress_{d}({x})')
                for y in range(2 ** d):
                    expected = int(Fraction(Q * y, 2 ** d) + Fraction(1, 2))
                    self.assertEqual(self.call(encoding.decompress, y, d), expected, f'Decompress_{d}({y})')

    def test_compress_loses_little(self):
        for d in (4, 10):
            bound = round(Q / 2 ** (d + 1))
            for x in range(0, Q, 7):
                error = (encoding.decompress(self.call(encoding.compress, x, d), d) - x) % Q
                self.assertLessEqual(min(error, Q - error), bound)


class TestSampling(KnownAnswerTestCase):

    def test_sample_ntt(self):
        f = as_lists(self.call(sampling.sample_ntt, self.call(hashes.xof, bytes(32), 0, 0)))
        self.assertEqual(len(f), N)
        self.assertTrue(all(0 <= c < Q for c in f))
        self.assertEqual(f, as_lists(sampling.sample_ntt(hashes.xof(bytes(32), 0, 0))))  # the same seed, the same polynomial
        self.assertNotEqual(f, as_lists(sampling.sample_ntt(hashes.xof(bytes(32), 0, 1))))

    def test_sample_ntt_first_coefficients(self):
        class Stream:  # starts with chosen bytes, then carries on with SHAKE output
            def __init__(self, first: bytes):
                self.first, self.rest = first, ShakeStream('shake_128')

            def squeeze(self, length: int) -> bytes:
                taken, self.first = self.first[:length], self.first[length:]
                return taken + self.rest.squeeze(length - len(taken))

            read = squeeze

        # 0x01 0x02 0x03 gives the 12-bit candidates 1 + 256 * 2 = 513 and 0 + 16 * 3 = 48, both less
        # than Q, then 0xFF 0xFF 0xFF gives 4095 twice, which is too big, so both are skipped
        f = as_lists(sampling.sample_ntt(Stream(bytes([0x01, 0x02, 0x03, 0xFF, 0xFF, 0xFF]))))
        self.assertEqual(f[:2], [513, 48])
        self.assertEqual(f[2:], as_lists(sampling.sample_ntt(Stream(b'')))[:254])

    def test_sample_poly_cbd(self):
        for eta in (2, 3):
            with self.subTest(eta=eta):
                f = as_lists(self.call(sampling.sample_poly_cbd, RANDOM.randbytes(64 * eta), eta))
                self.assertEqual(len(f), N)
                self.assertTrue(all(c <= eta or c >= Q - eta for c in f), 'coefficients are in [-eta, eta] mod Q')
                self.assertEqual(as_lists(sampling.sample_poly_cbd(bytes(64 * eta), eta)), [0] * N)
        # eta = 2 takes 4 bits per coefficient, lowest bits first: x = b0 + b1, y = b2 + b3, coefficient x - y
        self.assertEqual(as_lists(sampling.sample_poly_cbd(bytes([0b0011_0001]) + bytes(127), 2))[:2], [1, 2])      # 1-0, 2-0
        self.assertEqual(as_lists(sampling.sample_poly_cbd(bytes([0b1100_0000]) + bytes(127), 2))[:2], [0, Q - 2])  # 0-0, 0-2


class PolynomialClassTestCase(KnownAnswerTestCase):
    '''For tests of the classes in crypto/ml_kem/polynomials.py. Each test skips until the classes it needs
    exist.'''

    K = 3

    def classes(self, *names: str) -> list[type]:
        found = [getattr(polynomials, name, None) for name in names]
        missing = [name for name, cls in zip(names, found, strict=True) if cls is None]
        if missing:
            self.skipTest(f"not written yet: {', '.join(missing)} in crypto/ml_kem/polynomials.py")
        return found # pyright: ignore[reportReturnType]

    def assertKind(self, value, cls: type, what: str) -> None:
        self.assertIs(type(value), cls, f'{what} should be a {cls.__name__}, not a {type(value).__name__}')


class TestNtt(PolynomialClassTestCase):
    '''The number-theoretic transform (FIPS 203, Section 4.3) in Polynomial.ntt(), NttPolynomial.ntt_inverse()
    and the helpers they use: hand-checkable cases, and each direction on its own against ntt_slowly, the
    NTT worked out from its definition rather than from Algorithms 9 and 10.'''

    def test_bit_rev7(self):
        _, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        self.assertEqual([NttPolynomial.bit_rev7(i) for i in (0, 1, 2, 64, 127)], [0, 64, 32, 1, 127])

    def test_base_case_multiply(self):
        _, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        a0, a1, b0, b1, gamma = 5, 7, 11, 13, 17
        self.assertEqual(tuple(c % Q for c in NttPolynomial.base_case_multiply(a0, a1, b0, b1, gamma)),
                         ((a0 * b0 + a1 * b1 * gamma) % Q, (a0 * b1 + a1 * b0) % Q))

    def test_ntt_of_one(self):
        # The constant polynomial 1 is 1 in every slot of the NTT representation (pairs (1, 0))
        Polynomial, _ = self.classes('Polynomial', 'NttPolynomial')
        self.assertEqual(list(Polynomial([1] + [0] * 255).ntt()), [1, 0] * 128)

    def test_ntt_of_x_and_x_squared(self):
        # Small cases you can work out by hand. X leaves nothing to reduce in any slot: pairs (0, 1). X^2 is
        # gamma_i in slot i, as X^2 = gamma_i there: pairs (gamma_i, 0). The first gammas are 17 and
        # 17^129 mod Q = 3312 = -17 (BitRev7(0) = 0 and BitRev7(1) = 64)
        Polynomial, _ = self.classes('Polynomial', 'NttPolynomial')
        x, x_squared = Polynomial([0, 1] + [0] * 254), Polynomial([0, 0, 1] + [0] * 253)
        self.assertEqual(list(x.ntt()), [0, 1] * 128, 'NTT of X')
        x_squared_hat = list(x_squared.ntt())
        self.assertEqual(x_squared_hat[:4], [17, 0, Q - 17, 0], 'first two slots of the NTT of X^2')
        self.assertEqual(x_squared_hat, ntt_slowly([0, 0, 1] + [0] * 253), 'NTT of X^2')
        self.assertEqual(list(x_squared), [0, 0, 1] + [0] * 253, '.ntt() changed the polynomial it was called on')

    def test_ntt_matches_its_definition(self):
        Polynomial, _ = self.classes('Polynomial', 'NttPolynomial')
        f = random_polynomial()
        f_hat = list(Polynomial(f).ntt())
        expected = ntt_slowly(f)
        wrong = [i for i in range(N) if f_hat[i] != expected[i]]
        self.assertFalse(wrong, f"{len(wrong)} of the 256 coefficients are wrong, starting at index "
                                f"{wrong[0] if wrong else ''}: got {f_hat[wrong[0]] if wrong else ''}, "
                                f"expected {expected[wrong[0]] if wrong else ''}")

    def test_ntt_inverse_matches_its_definition(self):
        # From ntt_slowly's output, so this doesn't depend on .ntt() being right
        _, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        f = random_polynomial()
        self.assertEqual(list(NttPolynomial(ntt_slowly(f)).ntt_inverse()), f)
        self.assertEqual(list(NttPolynomial([1, 0] * 128).ntt_inverse()), [1] + [0] * 255, 'the inverse NTT of 1')


class TestPolynomialClasses(PolynomialClassTestCase):
    '''The classes in crypto/ml_kem/polynomials.py: the type rules (only NTT polynomials multiply, the two
    kinds never mix, results keep their kind) and the arithmetic, against slow, definition-based versions.
    Matrix @ Vector and Vector.dot are checked against the sums in FIPS 203 Section 2.4.7.'''

    def test_polynomial_holds_256_coefficients_mod_q(self):
        Polynomial, _ = self.classes('Polynomial', 'NttPolynomial')
        coefficients = random_polynomial()
        f = Polynomial(coefficients)
        self.assertEqual(len(f), N)
        self.assertEqual(list(f), coefficients, 'iterating gives the coefficients')
        self.assertEqual((f[0], f[255]), (coefficients[0], coefficients[255]), 'indexing gives the coefficients')
        self.assertEqual(list(Polynomial([Q + 1, -1] + [0] * 254))[:2], [1, Q - 1], 'coefficients are reduced mod Q')
        for length in (0, 255, 257):
            with self.assertRaises(ValueError, msg=f'{length} coefficients'):
                Polynomial([0] * length)
        coefficients[0] = (coefficients[0] + 1) % Q
        self.assertNotEqual(f[0], coefficients[0], 'changing the list afterwards changed the polynomial: copy it')

    def test_equality(self):
        Polynomial, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        coefficients = random_polynomial()
        self.assertEqual(Polynomial(coefficients), Polynomial(coefficients))
        self.assertNotEqual(Polynomial(coefficients), Polynomial([(c + 1) % Q for c in coefficients]))
        self.assertNotEqual(Polynomial(coefficients), NttPolynomial(coefficients),
                            'a Polynomial and an NttPolynomial are different things, even with the same numbers')

    def test_adding_and_subtracting_keep_the_kind(self):
        Polynomial, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        f, g = random_polynomial(), random_polynomial()
        for cls in (Polynomial, NttPolynomial):
            with self.subTest(kind=cls.__name__):
                total, difference = cls(f) + cls(g), cls(f) - cls(g)
                self.assertKind(total, cls, f'{cls.__name__} + {cls.__name__}')
                self.assertKind(difference, cls, f'{cls.__name__} - {cls.__name__}')
                self.assertEqual(list(total), [(a + b) % Q for a, b in zip(f, g, strict=True)])
                self.assertEqual(list(difference), [(a - b) % Q for a, b in zip(f, g, strict=True)])

    def test_the_two_kinds_never_mix(self):
        Polynomial, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        f, f_hat = Polynomial(random_polynomial()), NttPolynomial(random_polynomial())
        for name, operation in (('Polynomial + NttPolynomial', lambda: f + f_hat), ('NttPolynomial + Polynomial', lambda: f_hat + f),
                                ('Polynomial - NttPolynomial', lambda: f - f_hat), ('NttPolynomial - Polynomial', lambda: f_hat - f),
                                ('Polynomial * NttPolynomial', lambda: f * f_hat), ('NttPolynomial * Polynomial', lambda: f_hat * f)):
            with self.subTest(operation=name), self.assertRaises(TypeError, msg=f'{name} should raise TypeError'):
                operation()

    def test_only_ntt_polynomials_multiply(self):
        Polynomial, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        f, g = random_polynomial(), random_polynomial()
        with self.assertRaises(TypeError, msg='Polynomial * Polynomial should raise TypeError'):
            Polynomial(f) * Polynomial(g) # type: ignore
        product = NttPolynomial(f) * NttPolynomial(g)
        self.assertKind(product, NttPolynomial, 'NttPolynomial * NttPolynomial')
        self.assertEqual(list(product), multiply_in_ntt_domain(f, g))

    def test_ntt_and_back(self):
        Polynomial, NttPolynomial = self.classes('Polynomial', 'NttPolynomial')
        coefficients = random_polynomial()
        f_hat = Polynomial(coefficients).ntt()
        self.assertKind(f_hat, NttPolynomial, 'Polynomial.ntt()')
        self.assertEqual(list(f_hat), ntt_slowly(coefficients))
        f = f_hat.ntt_inverse()
        self.assertKind(f, Polynomial, 'NttPolynomial.ntt_inverse()')
        self.assertEqual(list(f), coefficients)
        self.assertFalse(hasattr(f_hat, 'ntt'), 'an NttPolynomial has .ntt(), so it could be transformed twice')
        self.assertFalse(hasattr(f, 'ntt_inverse'), 'a Polynomial has .ntt_inverse()')

    def test_multiplying_through_the_ntt(self):
        Polynomial, _ = self.classes('Polynomial', 'NttPolynomial')
        f, g = random_polynomial(), random_polynomial()
        product = (Polynomial(f).ntt() * Polynomial(g).ntt()).ntt_inverse()
        self.assertEqual(list(product), multiply_slowly(f, g), 'NTT, multiply, inverse NTT is f * g')

    def random_vector(self, cls: type) -> list:
        return [cls(random_polynomial()) for _ in range(self.K)]

    def test_vector_holds_polynomials_of_one_kind(self):
        Polynomial, NttPolynomial, Vector = self.classes('Polynomial', 'NttPolynomial', 'Vector')
        entries = self.random_vector(Polynomial)
        v = Vector(entries)
        self.assertEqual(len(v), self.K)
        self.assertEqual(list(v), entries, 'iterating gives the polynomials')
        self.assertEqual(v[1], entries[1], 'indexing gives the polynomials')
        with self.assertRaises(TypeError, msg='a Vector of both kinds should raise TypeError'):
            Vector([Polynomial(random_polynomial()), NttPolynomial(random_polynomial())])
        self.assertEqual(Vector(entries), Vector(list(entries)))
        self.assertNotEqual(Vector(entries), Vector(self.random_vector(Polynomial)))

    def test_adding_and_subtracting_vectors(self):
        Polynomial, NttPolynomial, Vector = self.classes('Polynomial', 'NttPolynomial', 'Vector')
        for cls in (NttPolynomial,):
            with self.subTest(kind=cls.__name__):
                u, v = self.random_vector(cls), self.random_vector(cls)
                total, difference = Vector(u) + Vector(v), Vector(u) - Vector(v)
                self.assertKind(total, Vector, 'Vector + Vector')
                self.assertEqual(list(total), [a + b for a, b in zip(u, v, strict=True)])
                self.assertEqual(list(difference), [a - b for a, b in zip(u, v, strict=True)])
                self.assertTrue(all(type(p) is cls for p in total), f'the sum of {cls.__name__} vectors holds {cls.__name__}s')
        with self.assertRaises(TypeError, msg='adding a vector of Polynomials to one of NttPolynomials'):
            Vector(self.random_vector(Polynomial)) + Vector(self.random_vector(NttPolynomial)) # type: ignore
        with self.assertRaises(ValueError, msg='adding vectors of different lengths should raise ValueError'):
            Vector(self.random_vector(Polynomial)) + Vector(self.random_vector(Polynomial)[:2]) # type: ignore

    def test_vector_ntt_and_back(self):
        Polynomial, NttPolynomial, Vector = self.classes('Polynomial', 'NttPolynomial', 'Vector')
        entries = self.random_vector(Polynomial)
        v_hat = Vector(entries).ntt()
        self.assertKind(v_hat, Vector, 'Vector.ntt()')
        self.assertEqual([as_lists(p) for p in v_hat], [ntt_slowly(as_lists(p)) for p in entries])
        self.assertTrue(all(type(p) is NttPolynomial for p in v_hat), 'Vector.ntt() holds NttPolynomials')
        self.assertEqual(v_hat.ntt_inverse(), Vector(entries))

    def test_dot_product(self):
        NttPolynomial, Vector = self.classes('NttPolynomial', 'Vector')
        u, v = [random_polynomial() for _ in range(self.K)], [random_polynomial() for _ in range(self.K)]
        result = Vector([NttPolynomial(p) for p in u]).dot(Vector([NttPolynomial(p) for p in v]))
        self.assertKind(result, NttPolynomial, 'Vector.dot()')
        self.assertEqual(list(result), sum_polynomials([multiply_in_ntt_domain(a, b) for a, b in zip(u, v, strict=True)]))

    def test_matrix_times_vector(self):
        NttPolynomial, Vector, Matrix = self.classes('NttPolynomial', 'Vector', 'Matrix')
        a = [[random_polynomial() for _ in range(self.K)] for _ in range(self.K)]
        u = [random_polynomial() for _ in range(self.K)]
        a_hat = Matrix([Vector([NttPolynomial(p) for p in row]) for row in a])
        u_hat = Vector([NttPolynomial(p) for p in u])
        product = a_hat @ u_hat
        self.assertKind(product, Vector, 'Matrix @ Vector')
        self.assertEqual(as_lists(product), [sum_polynomials([multiply_in_ntt_domain(a[i][j], u[j]) for j in range(self.K)])
                                             for i in range(self.K)], 'A @ u, entry i = sum of A[i][j] u[j]')
        transposed = a_hat.transpose() @ u_hat
        self.assertEqual(as_lists(transposed), [sum_polynomials([multiply_in_ntt_domain(a[j][i], u[j]) for j in range(self.K)])
                                                for i in range(self.K)], 'A.transpose() @ u, entry i = sum of A[j][i] u[j]')
        self.assertEqual(as_lists(a_hat), a, 'transpose() changed the matrix it was called on')


#########################################################################################
# K-PKE AND ML-KEM, AGAINST NIST'S VECTORS
def decode_polynomials(hex_value: str) -> list[list[int]]:
    '''Polynomials written with ByteEncode12, as in the intermediate-values files, back as lists: every 3
    bytes, read little-endian, are two 12-bit coefficients.'''
    data = bytes.fromhex(hex_value)
    coefficients: list[int] = []
    for i in range(0, len(data), 3):
        both = int.from_bytes(data[i:i + 3], 'little')
        coefficients += [both & 0xFFF, both >> 12]
    return [coefficients[i:i + N] for i in range(0, len(coefficients), N)]


def decode_polynomial(hex_value: str) -> list[int]:
    return decode_polynomials(hex_value)[0]


def decode_matrix(hex_value: str, k: int) -> list[list[list[int]]]:
    '''A k x k matrix, written row by row.'''
    entries = decode_polynomials(hex_value)
    return [entries[i * k:(i + 1) * k] for i in range(k)]


@functools.cache
def intermediate_values(name: str) -> dict[str, str]:
    return read_ml_kem_intermediates(vector_path('ml_kem', 'intermediate', f'{name}.txt'))


@dataclass
class StepRun:
    '''One run of a K-PKE function on a vector file's inputs: its local variables as it returned (or
    stopped with an error), and what it returned or the exception it raised.'''
    function: str
    values: dict[str, str]
    local_variables: dict[str, object]
    result: object
    g_inputs: list[bytes] = field(default_factory=list)  # KeyGen only: what G was given


def run_recording_locals(function, *args) -> tuple[dict[str, object], object]:
    '''function(*args), recording its local variables as it returns: (locals, result or exception).'''
    local_variables: dict[str, object] = {}

    def trace(frame, event, arg):
        if event == 'call' and frame.f_code is function.__code__:
            def trace_function(frame, event, arg):
                if event == 'return':
                    local_variables.update(frame.f_locals)
                return trace_function
            return trace_function
        return None

    previous_trace = sys.gettrace()
    sys.settrace(trace)
    try:
        result: object = function(*args)
    except Exception as error:  # noqa: BLE001 (any error: the steps before it are still worth checking)
        result = error
    finally:
        sys.settrace(previous_trace)
    return local_variables, result


@functools.cache
def run_keygen(name: str) -> StepRun:
    '''k_pke.keygen with G replaced by a stand-in that returns the file's rho and sigma (see
    TestKPkeKeyGenSteps for why).'''
    values = intermediate_values(name)
    seeds = (bytes.fromhex(values['ρ']), bytes.fromhex(values['σ']))
    g_inputs: list[bytes] = []

    def g_with_vector_seeds(c: bytes) -> tuple[bytes, bytes]:
        g_inputs.append(c)
        return seeds

    with contextlib.ExitStack() as patches:
        for module in (k_pke, hashes):  # keygen may call g() or hashes.g()
            patches.enter_context(mock.patch.object(module, 'g', g_with_vector_seeds))
        local_variables, result = run_recording_locals(k_pke.keygen, PARAMETER_SETS[name], bytes(32))
    return StepRun('keygen', values, local_variables, result, g_inputs)


@functools.cache
def run_encrypt(name: str) -> StepRun:
    values = intermediate_values(name)
    local_variables, result = run_recording_locals(k_pke.encrypt, PARAMETER_SETS[name], bytes.fromhex(values['ek']),
                                                   bytes.fromhex(values['m']), bytes.fromhex(values['r']))
    return StepRun('encrypt', values, local_variables, result)


@functools.cache
def run_decrypt(name: str) -> StepRun:
    values = intermediate_values(name)
    local_variables, result = run_recording_locals(k_pke.decrypt, PARAMETER_SETS[name], bytes.fromhex(values['NTT(s)']),
                                                   bytes.fromhex(values['c']))
    return StepRun('decrypt', values, local_variables, result)


class StepTestCase(KnownAnswerTestCase):
    '''Checks the local variables of one K-PKE function, run on C2SP's intermediate values
    (tests/vectors/ml_kem/intermediate), for all three parameter sets. Each test checks one variable,
    so the first failing test (in algorithm order) is the step to look at.'''

    run_steps = None  # run_keygen, run_encrypt or run_decrypt

    def for_each_parameter_set(self, check) -> None:
        '''check(params, step_run) for each parameter set.'''
        for name in ('ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'):
            with self.subTest(params=name):
                step_run = type(self).run_steps(name)
                if isinstance(step_run.result, NotImplementedError):
                    self.skipTest(f'not written yet: {step_run.result}')
                check(PARAMETER_SETS[name], step_run)

    def check_variable(self, variable: str, expected, kind: str | None = None) -> None:
        '''Checks one local variable in every parameter set. expected(params, values) gives its value: a
        polynomial, vector or matrix (lists), or bytes. kind is 'ntt' or 'normal', the representation its
        polynomials are in: if it holds polynomials.Polynomial or NttPolynomial objects, they must be the
        right one (plain lists can't say, so they aren't checked).'''
        def check(params, step_run):
            self.assertVariableEqual(step_run, variable, expected(params, step_run.values))
            if kind is not None:
                self.assertRepresentation(step_run.local_variables[variable], variable, kind)
        self.for_each_parameter_set(check)

    def assertRepresentation(self, value, variable: str, kind: str) -> None:
        '''Every polynomial object in value is an NttPolynomial (kind 'ntt') or a Polynomial ('normal').'''
        right = getattr(polynomials, 'NttPolynomial' if kind == 'ntt' else 'Polynomial', None)
        wrong = getattr(polynomials, 'Polynomial' if kind == 'ntt' else 'NttPolynomial', None)
        if right is None or wrong is None:
            return
        found: list[str] = []

        def walk(item, path: str) -> None:
            if isinstance(item, wrong) and not isinstance(item, right):
                found.append(path)
            elif not isinstance(item, (right, int, bytes, bytearray, str)):
                with contextlib.suppress(TypeError):
                    for i, entry in enumerate(item):
                        walk(entry, f'{path}[{i}]')

        walk(value, variable)
        if found:
            representation = 'the NTT representation' if kind == 'ntt' else 'the normal representation'
            shown = ', '.join(found[:4]) + (' and more' if len(found) > 4 else '')
            self.fail(f'{variable} should be in {representation}, so it should hold {right.__name__}s, '
                      f'but {shown} {"is a" if len(found) == 1 else "are"} {wrong.__name__}')

    def check_result(self, expected) -> None:
        '''Checks what the function returned: expected(values) gives the bytes it should return.'''
        def check(params, step_run):
            if isinstance(step_run.result, Exception):
                self.fail(f'{step_run.function} raised {type(step_run.result).__name__}: {step_run.result}')
            self.assertBytesEqual(step_run.result, expected(step_run.values), f'what {step_run.function} returns')
        self.for_each_parameter_set(check)

    def assertVariableEqual(self, step_run: StepRun, variable: str, expected) -> None:
        '''Compares a local variable with its expected value, naming every polynomial that's wrong and its
        first wrong coefficient.'''
        if variable not in step_run.local_variables:
            stopped = ''
            if isinstance(step_run.result, Exception):
                stopped = f' ({step_run.function} raised {type(step_run.result).__name__}: {step_run.result})'
            elif step_run.result is None:
                stopped = f' ({step_run.function} returned None: is it finished?)'
            self.fail(f'{step_run.function} has no local variable called {variable}{stopped}')
        got = step_run.local_variables[variable]
        if isinstance(expected, bytes):
            self.assertBytesEqual(got, expected, variable)
            return
        wrong: list[str] = []

        def describe(value) -> str:
            return type(value).__name__ + (f' of length {len(value)}' if isinstance(value, list) else '')

        def compare(got, want, path: str) -> None:
            if not isinstance(got, list) or len(got) != len(want):
                kind = 'coefficients' if isinstance(want[0], int) else 'entries'
                wrong.append(f'{path} should have {len(want)} {kind}, not be {describe(got)}')
            elif isinstance(want[0], int):  # a polynomial
                if got != want:
                    i = next(i for i in range(len(want)) if got[i] != want[i])
                    wrong.append(f'{path}: coefficient {i} is {got[i]!r}, expected {want[i]}')
            else:
                for i, (got_i, want_i) in enumerate(zip(got, want, strict=True)):
                    compare(got_i, want_i, f'{path}[{i}]')

        compare(as_lists(got), expected, variable)
        if wrong:
            self.fail(f'{len(wrong)} wrong:\n' + '\n'.join(wrong))


class TestKPkeKeyGenSteps(StepTestCase):
    '''Each step of k_pke.keygen (Algorithm 13). Name its local variables as in the algorithm: rho, sigma,
    A_hat, s, e, s_hat, e_hat, t_hat.

    The vector files were made with the 2023 draft of FIPS 203, which worked out (rho, sigma) as G(d)
    rather than G(d || k); every step after that is the same in the final standard. So keygen runs with G
    replaced by a stand-in that returns the file's rho and sigma.'''

    run_steps = staticmethod(run_keygen)

    def test_g_is_given_d_then_k(self):
        def check(params, step_run):
            self.assertEqual(step_run.g_inputs, [bytes(32) + bytes([params.k])], 'G should be called once, on d || k')
        self.for_each_parameter_set(check)
        self.check_variable('rho', lambda params, values: bytes.fromhex(values['ρ']))
        self.check_variable('sigma', lambda params, values: bytes.fromhex(values['σ']))

    def test_a_hat(self):
        self.check_variable('A_hat', lambda params, values: decode_matrix(values['A'], params.k), kind='ntt')

    def test_s(self):
        self.check_variable('s', lambda params, values: decode_polynomials(values['s']), kind='normal')

    def test_e(self):
        self.check_variable('e', lambda params, values: decode_polynomials(values['e']), kind='normal')

    def test_s_hat(self):
        self.check_variable('s_hat', lambda params, values: decode_polynomials(values['NTT(s)']), kind='ntt')

    def test_e_hat(self):
        self.check_variable('e_hat', lambda params, values: decode_polynomials(values['NTT(e)']), kind='ntt')

    def test_t_hat(self):
        self.check_variable('t_hat', lambda params, values: decode_polynomials(values['t']), kind='ntt')

    def test_keys(self):
        def check(params, step_run):
            if isinstance(step_run.result, Exception):
                self.fail(f'keygen raised {type(step_run.result).__name__}: {step_run.result}')
            ek, dk = step_run.result
            self.assertBytesEqual(ek, bytes.fromhex(step_run.values['ek']), 'ek_PKE (ByteEncode12(t_hat) || rho)')
            self.assertBytesEqual(dk, bytes.fromhex(step_run.values['NTT(s)']), 'dk_PKE (ByteEncode12(s_hat))')
        self.for_each_parameter_set(check)


class TestKPkeEncryptSteps(StepTestCase):
    '''Each step of k_pke.encrypt (Algorithm 14), encrypting the file's m with its ek and r. Name its local
    variables as in the algorithm: t_hat, rho, A_hat, y, e1, e2, y_hat, u, mu, v, c1, c2. (The vector files
    call y r, as the draft did.)'''

    run_steps = staticmethod(run_encrypt)

    def test_t_hat_and_rho(self):
        self.check_variable('t_hat', lambda params, values: decode_polynomials(values['t']), kind='ntt')
        self.check_variable('rho', lambda params, values: bytes.fromhex(values['ρ']))

    def test_a_hat(self):
        # The same matrix as in KeyGen: the transpose is taken when multiplying, in step 19
        self.check_variable('A_hat', lambda params, values: decode_matrix(values['A'], params.k), kind='ntt')

    def test_y(self):
        self.check_variable('y', lambda params, values: decode_polynomials(values['r (2)']), kind='normal')

    def test_e1(self):
        self.check_variable('e1', lambda params, values: decode_polynomials(values['e1']), kind='normal')

    def test_e2(self):
        self.check_variable('e2', lambda params, values: decode_polynomial(values['e2']), kind='normal')

    def test_y_hat(self):
        self.check_variable('y_hat', lambda params, values: decode_polynomials(values['NTT(r)']), kind='ntt')

    def test_u(self):
        self.check_variable('u', lambda params, values: decode_polynomials(values['u']), kind='normal')

    def test_mu(self):
        self.check_variable('mu', lambda params, values: decode_polynomial(values['μ']), kind='normal')

    def test_v(self):
        self.check_variable('v', lambda params, values: decode_polynomial(values['v']), kind='normal')

    def test_c1(self):
        self.check_variable('c1', lambda params, values: bytes.fromhex(values['c1']))

    def test_c2(self):
        self.check_variable('c2', lambda params, values: bytes.fromhex(values['c2']))

    def test_ciphertext(self):
        self.check_result(lambda values: bytes.fromhex(values['c']))


class TestKPkeDecryptSteps(StepTestCase):
    '''Each step of k_pke.decrypt (Algorithm 15), decrypting the file's c with its dk_PKE. Name its local
    variables as in the algorithm: c1, c2, u_prime, v_prime, s_hat, w. (The vector files call u' and v'
    u^d and v^d.)'''

    run_steps = staticmethod(run_decrypt)

    def test_c1_and_c2(self):
        self.check_variable('c1', lambda params, values: bytes.fromhex(values['c1']))
        self.check_variable('c2', lambda params, values: bytes.fromhex(values['c2']))

    def test_u_prime(self):
        self.check_variable('u_prime', lambda params, values: decode_polynomials(values['uᵈ']), kind='normal')

    def test_v_prime(self):
        self.check_variable('v_prime', lambda params, values: decode_polynomial(values['vᵈ']), kind='normal')

    def test_s_hat(self):
        self.check_variable('s_hat', lambda params, values: decode_polynomials(values['NTT(s)']), kind='ntt')

    def test_w(self):
        self.check_variable('w', lambda params, values: decode_polynomial(values['w']), kind='normal')

    def test_message(self):
        self.check_result(lambda values: bytes.fromhex(values['m']))


class TestKPke(KnownAnswerTestCase):

    def test_keygen_gives_the_start_of_ml_kems_keys(self):
        # ML-KEM's ek is K-PKE's ek, and its dk starts with K-PKE's dk
        for group in vector_groups('ML-KEM-keyGen-FIPS203.json'):
            params = PARAMETER_SETS[group['parameterSet']]
            with self.subTest(params=params.name):
                def check(case, params=params):
                    ek, dk = k_pke.keygen(params, bytes.fromhex(case['d']))
                    self.assertBytesEqual(ek, bytes.fromhex(case['ek']), 'ek_PKE')
                    self.assertBytesEqual(dk, bytes.fromhex(case['dk'])[:384 * params.k], 'dk_PKE')
                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")

    def test_decrypt_undoes_encrypt(self):
        params = ML_KEM_1024
        ek, dk = self.call(k_pke.keygen, params, bytes(32))
        message = RANDOM.randbytes(32)
        ciphertext = self.call(k_pke.encrypt, params, ek, message, bytes(range(32)))
        self.assertEqual(len(ciphertext), params.ciphertext_size)
        self.assertEqual(self.call(k_pke.decrypt, params, dk, ciphertext), message)


class TestMlKem(KnownAnswerTestCase):

    def test_parameter_sizes_match_the_vectors(self):
        for group in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'encapsulation'):
            params, case = PARAMETER_SETS[group['parameterSet']], group['tests'][0]
            self.assertEqual(params.encapsulation_key_size, len(case['ek']) // 2)
            self.assertEqual(params.decapsulation_key_size, len(case['dk']) // 2)
            self.assertEqual(params.ciphertext_size, len(case['c']) // 2)

    def test_keygen_internal(self):
        for group in vector_groups('ML-KEM-keyGen-FIPS203.json'):
            params = PARAMETER_SETS[group['parameterSet']]
            with self.subTest(params=params.name):
                def check(case, params=params):
                    ek, dk = kem.keygen_internal(params, bytes.fromhex(case['d']), bytes.fromhex(case['z']))
                    self.assertBytesEqual(ek, bytes.fromhex(case['ek']), 'ek')
                    self.assertBytesEqual(dk, bytes.fromhex(case['dk']), 'dk')
                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")

    def test_encaps_internal(self):
        for group in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'encapsulation'):
            params = PARAMETER_SETS[group['parameterSet']]
            with self.subTest(params=params.name):
                def check(case, params=params):
                    key, ciphertext = kem.encaps_internal(params, bytes.fromhex(case['ek']), bytes.fromhex(case['m']))
                    self.assertBytesEqual(ciphertext, bytes.fromhex(case['c']), 'ciphertext')
                    self.assertEqual(key, bytes.fromhex(case['k']), 'shared key')
                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")

    def test_decaps_internal(self):
        # Half the ciphertexts were changed: for those, k is the implicit rejection key J(z || c)
        for group in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'decapsulation'):
            params = PARAMETER_SETS[group['parameterSet']]
            with self.subTest(params=params.name):
                def check(case, params=params):
                    key = kem.decaps_internal(params, bytes.fromhex(case['dk']), bytes.fromhex(case['c']))
                    self.assertEqual(key, bytes.fromhex(case['k']), case['reason'])
                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")

    def test_encapsulation_key_check(self):
        for group in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'encapsulationKeyCheck'):
            params = PARAMETER_SETS[group['parameterSet']]
            with self.subTest(params=params.name):
                def check(case, params=params):
                    self.assertEqual(kem.check_encapsulation_key(params, bytes.fromhex(case['ek'])), case['testPassed'], case['reason'])
                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")

    def test_decapsulation_key_check(self):
        for group in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'decapsulationKeyCheck'):
            params = PARAMETER_SETS[group['parameterSet']]
            with self.subTest(params=params.name):
                def check(case, params=params):
                    self.assertEqual(kem.check_decapsulation_key(params, bytes.fromhex(case['dk'])), case['testPassed'], case['reason'])
                self.check_cases(group['tests'], check, name=lambda case: f"tcId {case['tcId']}")


class TestMlKemForTheApp(KnownAnswerTestCase):

    def test_both_sides_get_the_same_key(self):
        for params in PARAMETER_SETS.values():
            with self.subTest(params=params.name):
                ek, dk = self.call(kem.keygen, params)
                key, ciphertext = self.call(kem.encaps, params, ek)
                self.assertEqual(self.call(kem.decaps, params, dk, ciphertext), key)
                self.assertNotEqual(kem.keygen(params), (ek, dk), 'each key pair is new')

    def test_bad_keys_are_refused(self):
        group = next(g for g in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'encapsulationKeyCheck')
                     if any(not case['testPassed'] for case in g['tests']))
        params, bad = PARAMETER_SETS[group['parameterSet']], next(case for case in group['tests'] if not case['testPassed'])
        with self.assertRaises(kem.InvalidKey):
            self.call(kem.encaps, params, bytes.fromhex(bad['ek']))

        group = next(g for g in vector_groups('ML-KEM-encapDecap-FIPS203.json', 'decapsulationKeyCheck')
                     if any(not case['testPassed'] for case in g['tests']))
        params, bad = PARAMETER_SETS[group['parameterSet']], next(case for case in group['tests'] if not case['testPassed'])
        with self.assertRaises(kem.InvalidKey):
            self.call(kem.decaps, params, bytes.fromhex(bad['dk']), bytes(params.ciphertext_size))


if __name__ == '__main__':
    unittest.main()
