'''Checks crypto/jacobian.py against the affine arithmetic in Point, which the NIST tests check. Functions that
haven't been written yet (still raise NotImplementedError) are skipped. Run from the project root:
    ./venv/bin/python -m unittest tests.test_jacobian

The results of add and double are turned back into (x, y) by jacobian_to_xy below, not by the module's own
to_affine, so a mistake in to_affine can't hide a mistake in add or double (or the other way round). Inputs are
given with Z ≠ 1 as well as Z = 1, because formulas that only work when Z = 1 are a common mistake.'''

# Python Imports
import random
import unittest

# Local Imports
from crypto.ec import jacobian
from crypto.ec.elliptic_curves import EllipticCurve, Point, finite
from protocol import Protocol

# The app's curves (a = -3), and one with another a, so a formula that assumes a = -3 is caught
CURVE_NAMES: tuple[str, ...] = (*Protocol.SUPPORTED_CURVES, 'brainpoolP256r1')
# A small valid call of each function: one still raising NotImplementedError hasn't been written yet
PROBES: dict[str, tuple] = {'to_jacobian': (1, 2), 'to_affine': (jacobian.INFINITY, 7),
                            'double': (jacobian.INFINITY, 0, 7), 'add': (jacobian.INFINITY, jacobian.INFINITY, 0, 7)}
SCALINGS: tuple[int, ...] = (1, 2, 0xC0FFEE, -5)  # λ in (λ²x, λ³y, λ): all represent the same point


def jacobian_to_xy(point: jacobian.JacobianPoint, p: int) -> tuple[int, int] | None:
    '''x = X/Z², y = Y/Z³, worked out here independently of the code being tested. None for infinity.'''
    X, Y, Z = point
    if Z % p == 0:
        return None
    z_inverse = pow(Z, -1, p)
    return X * z_inverse**2 % p, Y * z_inverse**3 % p


def scaled(point: Point, scaling: int) -> jacobian.JacobianPoint:
    '''A Jacobian representation of point with Z = scaling, built without the code being tested.'''
    p = point.curve.p
    return point.x * scaling**2 % p, point.y * scaling**3 % p, scaling % p


def xy(point: Point) -> tuple[int, int]:
    return point.x, point.y


def negative(point: Point) -> Point:
    return Point(point.x, (-point.y) % point.curve.p, point.curve)


class TestJacobian(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        rng = random.Random(20261216)
        cls.curves: dict[str, EllipticCurve] = {name: EllipticCurve(name) for name in CURVE_NAMES}
        # Two unrelated points on each curve, from the (NIST-checked) affine multiplication
        cls.points: dict[str, tuple[Point, Point]] = {
            name: (finite(rng.randrange(2, ec.n) * ec.G), finite(rng.randrange(2, ec.n) * ec.G))
            for name, ec in cls.curves.items()}

    def require(self, *names: str) -> None:
        '''Skips the test if any of these functions hasn't been written yet. (Checked before the subtests start:
        skipping from inside one confuses unittest.)'''
        missing = []
        for name in names:
            try:
                getattr(jacobian, name)(*PROBES[name])
            except NotImplementedError:
                missing.append(name)
        if missing:
            self.skipTest(f"not written yet: {', '.join(missing)} in crypto/jacobian.py")

    def each_curve(self) -> list[tuple[str, EllipticCurve, Point, Point]]:
        '''(name, curve, P, Q) for each curve. Each test opens its own subTest: one opened in here (a generator)
        wouldn't see assertions failing in the test.'''
        return [(name, ec, *self.points[name]) for name, ec in self.curves.items()]

    # Conversions

    def test_to_jacobian_is_the_same_point(self):
        self.require('to_jacobian')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                self.assertEqual(jacobian_to_xy(jacobian.to_jacobian(P.x, P.y), ec.p), xy(P))

    def test_to_affine_undoes_any_scaling(self):
        self.require('to_affine')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                for scaling in SCALINGS:
                    self.assertEqual(jacobian.to_affine(scaled(P, scaling), ec.p), xy(P), f'Z = {scaling}')

    def test_to_affine_of_infinity_is_none(self):
        self.require('to_affine')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                for point in (jacobian.INFINITY, (P.x, P.y, 0), (5, 7, ec.p)):  # any Z ≡ 0 (mod p)
                    self.assertIsNone(jacobian.to_affine(point, ec.p), point)

    def test_round_trip(self):
        self.require('to_jacobian', 'to_affine')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                self.assertEqual(jacobian.to_affine(jacobian.to_jacobian(P.x, P.y), ec.p), xy(P))

    # Doubling

    def test_double_matches_affine_doubling(self):
        self.require('double')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                for scaling in SCALINGS:
                    result = jacobian.double(scaled(P, scaling), ec.a, ec.p)
                    self.assertEqual(jacobian_to_xy(result, ec.p), xy(finite(P + P)), f'Z = {scaling}')

    def test_double_of_infinity_is_infinity(self):
        self.require('double')
        for name, ec, _, _ in self.each_curve():
            with self.subTest(curve=name):
                self.assertIsNone(jacobian_to_xy(jacobian.double(jacobian.INFINITY, ec.a, ec.p), ec.p))

    # Addition

    def test_add_matches_affine_addition(self):
        self.require('add')
        for name, ec, P, Q in self.each_curve():
            with self.subTest(curve=name):
                expected = xy(finite(P + Q))
                for scaling_p in SCALINGS:
                    for scaling_q in SCALINGS:
                        result = jacobian.add(scaled(P, scaling_p), scaled(Q, scaling_q), ec.a, ec.p)
                        self.assertEqual(jacobian_to_xy(result, ec.p), expected, f'Z = {scaling_p}, {scaling_q}')

    def test_add_works_both_ways_round(self):
        self.require('add')
        for name, ec, P, Q in self.each_curve():
            with self.subTest(curve=name):
                result = jacobian.add(scaled(Q, 3), scaled(P, 7), ec.a, ec.p)
                self.assertEqual(jacobian_to_xy(result, ec.p), xy(finite(P + Q)))

    def test_adding_a_point_to_itself_doubles_it(self):
        '''The usual addition formulas fail here, even when the two representations differ.'''
        self.require('add')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                for scaling_a, scaling_b in ((1, 1), (2, 2), (1, 0xC0FFEE), (2, -5)):
                    result = jacobian.add(scaled(P, scaling_a), scaled(P, scaling_b), ec.a, ec.p)
                    self.assertEqual(jacobian_to_xy(result, ec.p), xy(finite(P + P)), f'Z = {scaling_a}, {scaling_b}')

    def test_adding_a_points_negative_gives_infinity(self):
        self.require('add')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                for scaling_a, scaling_b in ((1, 1), (2, 0xC0FFEE)):
                    result = jacobian.add(scaled(P, scaling_a), scaled(negative(P), scaling_b), ec.a, ec.p)
                    self.assertIsNone(jacobian_to_xy(result, ec.p), f'Z = {scaling_a}, {scaling_b}')

    def test_infinity_is_the_identity(self):
        self.require('add')
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                representation = scaled(P, 0xC0FFEE)
                self.assertEqual(jacobian_to_xy(jacobian.add(jacobian.INFINITY, representation, ec.a, ec.p),
                                                ec.p), xy(P), 'infinity + P')
                self.assertEqual(jacobian_to_xy(jacobian.add(representation, jacobian.INFINITY, ec.a, ec.p),
                                                ec.p), xy(P), 'P + infinity')
                self.assertIsNone(jacobian_to_xy(jacobian.add(jacobian.INFINITY, jacobian.INFINITY, ec.a,
                                                           ec.p), ec.p), 'infinity + infinity')

    # Together

    def test_a_whole_multiplication_matches_affine(self):
        '''k * P using only add and double, converting once at the end: what Point.__mul__ will do.'''
        self.require('add', 'double')
        rng = random.Random(1)
        for name, ec, P, _ in self.each_curve():
            with self.subTest(curve=name):
                k = rng.randrange(1, ec.n)
                result, addend = jacobian.INFINITY, scaled(P, 1)
                for bit in bin(k)[2:]:
                    result = jacobian.double(result, ec.a, ec.p)
                    if bit == '1':
                        result = jacobian.add(result, addend, ec.a, ec.p)
                self.assertEqual(jacobian_to_xy(result, ec.p), xy(finite(k * P)))


if __name__ == '__main__':
    unittest.main()
