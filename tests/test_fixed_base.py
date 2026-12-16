'''Checks crypto/fixed_base.py against the affine arithmetic in Point, which the NIST tests check. Functions that
haven't been written yet (still raise NotImplementedError) are skipped. Run from the project root:
    ./venv/bin/python -m unittest tests.test_fixed_base

As in tests/test_jacobian.py, Jacobian results are turned back into (x, y) by this file's own jacobian_to_xy,
not the module being tested.'''

# Python Imports
import random
import unittest
from unittest import mock

# Local Imports
from crypto.ec import fixed_base, jacobian
from crypto.ec.elliptic_curves import EllipticCurve, InfinitePoint, Point, finite
from protocol import Protocol
from tests.test_jacobian import jacobian_to_xy, negative, scaled, xy

# The app's curves (a = -3), and one with another a
CURVE_NAMES: tuple[str, ...] = (*Protocol.SUPPORTED_CURVES, 'brainpoolP256r1')

# A small valid call of each function: one still raising NotImplementedError hasn't been written yet
PROBES: dict[str, tuple] = {'recode': (1, 1), 'build_table': (0, 1, 0, 7, 0),
                            'add_affine': (jacobian.INFINITY, (1, 2), 0, 7), 'multiply': (0, [], 7, 0, 7)}


def expected_xy(point: Point | InfinitePoint) -> tuple[int, int] | None:
    return None if isinstance(point, InfinitePoint) else xy(point)


class TestFixedBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        rng = random.Random(20261216)
        cls.curves: dict[str, EllipticCurve] = {name: EllipticCurve(name) for name in CURVE_NAMES}
        cls.points: dict[str, tuple[Point, Point]] = {
            name: (finite(rng.randrange(2, ec.n) * ec.G), finite(rng.randrange(2, ec.n) * ec.G))
            for name, ec in cls.curves.items()}
        cls.tables: dict[str, fixed_base.Table] = {}  # built once, by table(), when build_table exists

    def require(self, *names: str) -> None:
        '''Skips the test if any of these functions hasn't been written yet.'''
        missing = []
        for name in names:
            try:
                getattr(fixed_base, name)(*PROBES[name])
            except NotImplementedError:
                missing.append(name)
            except Exception:  # noqa: BLE001, S110 - the probe's inputs may not suit it, but it exists
                pass
        if missing:
            self.skipTest(f"not written yet: {', '.join(missing)} in crypto/fixed_base.py")

    def each_curve(self) -> list[tuple[str, EllipticCurve, Point, Point]]:
        return [(name, ec, *self.points[name]) for name, ec in self.curves.items()]

    def table(self, ec: EllipticCurve) -> fixed_base.Table:
        if ec.name not in self.tables:
            self.tables[ec.name] = fixed_base.build_table(ec.G.x, ec.G.y, ec.a, ec.p, fixed_base.digit_count(ec.n))
        return self.tables[ec.name]

    # Recoding

    def check_recoding(self, k: int, count: int) -> None:
        digits = fixed_base.recode(k, count)
        largest = 2**fixed_base.WINDOW - 1
        self.assertEqual(len(digits), count, 'number of digits')
        self.assertTrue(all(d % 2 == 1 and -largest <= d <= largest for d in digits),
                        f'every digit odd, between -{largest} and {largest}: {digits}')
        self.assertEqual(sum(d << (fixed_base.WINDOW * i) for i, d in enumerate(digits)), k, 'digits add up to k')

    def test_recode_small_numbers(self):
        self.require('recode')
        for k in (1, 3, 15, 17, 31, 33, 255, 257, 0x10001):
            with self.subTest(k=k):
                self.check_recoding(k, fixed_base.digit_count(k))

    def test_recode_every_scalar_the_curves_will_use(self):
        '''multiply recodes k + n or k + 2n, whichever is odd: from n + 1 up to just under 3n.'''
        self.require('recode')
        rng = random.Random(2)
        for name, ec, _, _ in self.each_curve():
            with self.subTest(curve=name):
                count = fixed_base.digit_count(ec.n)
                for k in (1, 2, ec.n - 1, ec.n - 2, *(rng.randrange(1, ec.n) for _ in range(30))):
                    self.check_recoding(k + ec.n if (k + ec.n) % 2 else k + 2 * ec.n, count)

    # The table

    def test_table_shape(self):
        self.require('build_table')
        for name, ec, _, _ in self.each_curve():
            with self.subTest(curve=name):
                table = self.table(ec)
                self.assertEqual(len(table), fixed_base.digit_count(ec.n), 'one row per digit')
                self.assertTrue(all(len(row) == 2**(fixed_base.WINDOW - 1) for row in table), '8 entries a row')
                self.assertTrue(all(len(entry) == 2 for row in table for entry in row), 'entries are affine (x, y)')

    def test_table_entries(self):
        '''table[i][j] = (2j + 1)·16ⁱ·G, checked for every j in the first, second and last rows and a sample of
        the rest.'''
        self.require('build_table')
        rng = random.Random(3)
        for name, ec, _, _ in self.each_curve():
            with self.subTest(curve=name):
                table = self.table(ec)
                rows = {0, 1, len(table) - 1, *rng.sample(range(len(table)), 4)}
                for i in sorted(rows):
                    for j, entry in enumerate(table[i]):
                        expected = finite(((2 * j + 1) << (fixed_base.WINDOW * i)) * ec.G)
                        self.assertEqual(entry, xy(expected), f'table[{i}][{j}]')

    # Mixed addition

    def test_add_affine_matches_affine_addition(self):
        self.require('add_affine')
        for name, ec, P, Q in self.each_curve():
            with self.subTest(curve=name):
                for scaling in (1, 2, 0xC0FFEE, -5):
                    result = fixed_base.add_affine(scaled(P, scaling), xy(Q), ec.a, ec.p)
                    self.assertEqual(jacobian_to_xy(result, ec.p), xy(finite(P + Q)), f'Z = {scaling}')

    def test_add_affine_special_cases(self):
        self.require('add_affine')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                self.assertEqual(jacobian_to_xy(fixed_base.add_affine(jacobian.INFINITY, xy(P), ec.a, ec.p), ec.p),
                                 xy(P), 'infinity + P')
                for scaling in (1, 0xC0FFEE):
                    self.assertEqual(jacobian_to_xy(fixed_base.add_affine(scaled(P, scaling), xy(P), ec.a, ec.p),
                                                    ec.p), xy(finite(P + P)), f'P + P, Z = {scaling}')
                    self.assertIsNone(jacobian_to_xy(fixed_base.add_affine(scaled(P, scaling), xy(negative(P)), ec.a,
                                                                           ec.p), ec.p), f'P + (-P), Z = {scaling}')

    # Multiplying

    def test_multiply_matches_the_ladder(self):
        self.require('recode', 'build_table', 'add_affine', 'multiply')
        rng = random.Random(4)
        for name, ec, _, _ in self.each_curve():
            with self.subTest(curve=name):
                table = self.table(ec)
                for k in (*(rng.randrange(1, ec.n) for _ in range(10)),
                          1, 2, 3, 15, 16, 17, ec.n - 1, ec.n - 2, ec.n + 5, 3 * ec.n + 5, 10 * ec.n + 1,  # above n too
                          1 << 100, (1 << 200) + 1, 0x1000000000000000000000000000000F):  # many 0 hex digits
                    self.assertEqual(fixed_base.multiply(k, table, ec.n, ec.a, ec.p), xy(finite(k * ec.G)), f'k = {k}')

    def test_multiply_by_a_multiple_of_n_is_infinity(self):
        self.require('recode', 'build_table', 'add_affine', 'multiply')
        for name, ec, _, _ in self.each_curve():
            with self.subTest(curve=name):
                for k in (0, ec.n, 2 * ec.n):
                    self.assertIsNone(fixed_base.multiply(k, self.table(ec), ec.n, ec.a, ec.p), f'k = {k}')

    def test_every_scalar_takes_the_same_steps(self):
        '''The same number of add_affine calls for every k, whatever its length or digits. (It can't check the
        steps take the same time, only that there are the same number of them.)'''
        self.require('recode', 'build_table', 'add_affine', 'multiply')
        rng = random.Random(5)
        ec = self.curves['P-256']
        table = self.table(ec)
        counts: dict[int, int] = {}
        for k in (1, 2, 1 << 100, (1 << 200) + 1, ec.n - 1, *(rng.randrange(1, ec.n) for _ in range(5))):
            with mock.patch.object(fixed_base, 'add_affine', wraps=fixed_base.add_affine) as counted:
                fixed_base.multiply(k, table, ec.n, ec.a, ec.p)
            counts[k] = counted.call_count
        self.assertEqual(len(set(counts.values())), 1, f'add_affine calls for each k: {counts}')
        self.assertEqual(next(iter(counts.values())), fixed_base.digit_count(ec.n), 'one add_affine per digit')


if __name__ == '__main__':
    unittest.main()
