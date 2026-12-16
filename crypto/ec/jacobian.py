'''Point arithmetic in Jacobian coordinates, so scalar multiplication needs one modular inverse instead of one
per addition. Checked by tests/test_jacobian.py; time it with tests/benchmark_multiply.py.

Coordinates
    A Jacobian point (X, Y, Z) stands for the ordinary (affine) point x = X / Z², y = Y / Z³ (mod p).
    The same point has many representations: (λ²X, λ³Y, λZ) is the same point for any λ ≠ 0. So compare
    points by converting them, never by comparing the tuples.
    Any (X, Y, Z) with Z ≡ 0 (mod p) is the point at infinity. INFINITY is the usual one to return.

Converting (the formulas page below only gives the definition above, so these come straight from it)
    affine → Jacobian: any Z ≠ 0 will do; Z = 1 makes Z² = Z³ = 1, so X = x and Y = y.
    Jacobian → affine: infinity if Z ≡ 0. Otherwise x = X·(Z⁻¹)², y = Y·(Z⁻¹)³ (mod p), working out
                      Z⁻¹ = pow(Z, -1, p) once and reusing it.

Why it's faster
    An affine addition divides (one pow(x, -1, p), which is most of the time multiplying takes now). In
    Jacobian coordinates, addition and doubling only multiply, add and subtract. The division happens once, in
    to_affine, at the end of a whole scalar multiplication.

How it plugs in
    Point.__mul__ converts self with to_jacobian, runs its loop with add and double, then converts the result
    back with to_affine and builds a Point (or returns INF_POINT for None). Nothing outside __mul__ changes.

Formulas
    The Explicit-Formulas Database lists them, with operation counts. For any a:
        https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html     ("dbl-2007-bl", "add-2007-bl")
    Only for curves with a = -3, which includes the NIST curves:
        https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html   (adds faster doublings, e.g. "dbl-2001-b")
    The tests also run brainpoolP256r1, whose a isn't -3, so an a = -3 doubling fails there. Either use the
    general one, or use the a = -3 one only when a ≡ -3 (mod p).
    Skip the "madd" and "mdbl" formulas for now: they assume an input has Z = 1, which is only true right
    after to_jacobian.

    The addition formulas assume neither point is infinity and the two points are different; add has to handle
    those cases itself, before using them:
        either point infinity   return the other one.
        P + P                   the formulas give Z = 0 (infinity), which is wrong: return double(P) instead.
        P + (-P)                the formulas do give Z = 0 here, which is right (infinity).
    To tell these apart without dividing, compare the points the way the formulas do internally: in
    add-2007-bl, U1 == U2 means the x's are equal (so P + P or P + (-P)), and then S1 == S2 means the y's are
    too (P + P).

Everything here works on plain ints, not Point or EllipticCurve: it's the inner loop of every multiplication,
so tuples are used for speed, and it means this module doesn't need to import elliptic_curves (which will
import it: importing each other would be circular).'''

type JacobianPoint = tuple[int, int, int]   # (X, Y, Z)

INFINITY: JacobianPoint = (1, 1, 0)


def to_jacobian(x: int, y: int) -> JacobianPoint:
    '''The affine point (x, y) in Jacobian coordinates.'''
    return (x, y, 1)


def to_affine(point: JacobianPoint, p: int) -> tuple[int, int] | None:
    '''The affine (x, y) this point stands for, each in [0, p); None for the point at infinity.
    This is the one place that should need a modular inverse.'''
    X, Y, Z = point
    if Z % p == 0:
        return None

    inverse_Z = pow(Z, -1, p)
    x = X * inverse_Z**2 % p
    y = Y * inverse_Z**3 % p
    return x, y

def _dbl_2007_bl(point: JacobianPoint, a: int, p: int) -> JacobianPoint:
    '''Default procedure. Wroks for any a.
    https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html#doubling-dbl-2007-bl'''
    X, Y, Z = point
        
    XX = X * X
    YY = (Y * Y) % p
    YYYY = (YY * YY) % p
    ZZ = (Z * Z) % p
    ZZZZ = (ZZ * ZZ) % p

    S = (2 * ((X + YY)**2 - XX - YYYY)) % p
    M = (3*XX + a*ZZZZ) % p
    T = (M * M) - 2*S

    X3 = T
    Y3 = M * (S - T) - 8*YYYY
    Z3 = (Y + Z)**2 - YY - ZZ
    return X3 % p, Y3 % p, Z3 % p

def _dbl_2001_b(point: JacobianPoint, a: int, p: int) -> JacobianPoint:
    '''Fast doubling formula. Only works when a ≡ -3 (mod p).
    https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#doubling-dbl-2001-b'''
    X, Y, Z = point

    delta = Z * Z
    gamma = (Y * Y) % p
    beta = (X * gamma) % p
    alpha = (3 * (X - delta) * (X + delta)) % p
    
    X3 = alpha**2 - 8*beta
    Y3 = alpha * (4*beta - X3) - 8*gamma**2
    Z3 = (Y + Z)**2 - gamma - delta
    return X3 % p, Y3 % p, Z3 % p


def double(point: JacobianPoint, a: int, p: int) -> JacobianPoint:
    '''point + point, for the curve y² = x³ + ax + b over the integers mod p. Infinity doubles to infinity.'''
    # Use fast doubling if a ≡ -3 (mod p) as is the case for NIST curves
    if a == -3 % p:
        return _dbl_2001_b(point, a, p)
    
    # Otherwise use the default procedure
    return _dbl_2007_bl(point, a, p)



def add(p1: JacobianPoint, p2: JacobianPoint, a: int, p: int) -> JacobianPoint:
    '''p1 + p2, for any two points: either may be infinity, they may be the same point (in different
    representations), or one may be the negative of the other. Works for any a.
    https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html#addition-add-2007-bl'''
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2

    # Check inifinites
    if Z1 % p == 0:
        return p2
    if Z2 % p == 0:
        return p1

    Z1Z1 = (Z1 * Z1) % p
    Z2Z2 = (Z2 * Z2) % p
    
    U1 = (X1 * Z2Z2) % p
    U2 = (X2 * Z1Z1) % p
    S1 = (Y1 * Z2 * Z2Z2) % p
    S2 = (Y2 * Z1 * Z1Z1) % p

    if U1 == U2 and S1 == S2:  # P + P
        return double(p1, a, p)
    if U1 == U2 and S1 != S2:  # P + (-P)
        return INFINITY

    H = (U2 - U1) % p
    I = pow(2*H, 2, p)
    J = (H * I) % p
    r = (2 * (S2 - S1)) % p
    V = (U1 * I) % p

    X3 = (r**2) - J - 2*V
    Y3 = r * (V - X3) - 2*S1*J
    Z3 = ((Z1 + Z2)**2 - Z1Z1 - Z2Z2) * H
    return X3 % p, Y3 % p, Z3 % p
