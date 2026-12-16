'''k·G for the curve's generator G, using a table of multiples of G worked out once per curve. Every keygen,
signature and ECIES R multiplies G, so this is the multiplication the app does most. Checked by
tests/test_fixed_base.py; time it with tests/benchmark_multiply.py.

The idea
    Write k in base 16: k = d₀ + d₁·16 + d₂·16² + ... Then k·G = d₀·G + d₁·(16·G) + d₂·(16²·G) + ..., and the
    points dᵢ·16ⁱ·G don't depend on k, so they can be worked out in advance. k·G is then one table lookup and
    one addition per digit, with no doublings: 65 additions for P-256, against 256 additions and 256 doublings
    in the ladder.

Digits that are never 0
    With ordinary digits 0-15, a 0 digit means adding infinity, which add skips: the time would depend on how
    many digits of k are 0. Instead, use signed odd digits: every digit is one of ±1, ±3, ..., ±15. Then:
        - no digit is 0, so every step is a real addition, and every k takes the same steps;
        - the table only needs the positive odd multiples (1, 3, ..., 15)·16ⁱ·G: 8 per digit, not 16, and
          -P is just (x, p - y);
        - every k has the same number of digits (digit_count).
    This needs k to be odd. n is odd, so exactly one of k + n and k + 2n is odd, and both give the same point
    as k (n·G is infinity). Use whichever is odd: that also gives every k the same length, as in the ladder.

    The recoding that gives these digits, for odd k, is from Joye and Tunstall, "Exponent recoding and regular
    exponentiation algorithms" (2009), Algorithm 6 there: repeatedly take the digit d = (k mod 2^(w+1)) - 2^w,
    which is odd, then k = (k - d) / 2^w, which is odd again; the last digit is what's left of k. Here w is
    WINDOW (4, for base 16).

The table
    table[i][j] = (2j + 1)·16ⁱ·G for i < digit_count(n) and j < 8, in affine coordinates (x, y): affine because
    it's stored once and used many times, and it lets each addition use the cheaper mixed formula.
    For digit d at position i, the entry is table[i][|d| // 2], negated if d < 0.
    Build it with the Jacobian functions (doubling to get from 16ⁱ·G to 16ⁱ⁺¹·G), then convert each entry with
    to_affine. Do it once per curve: build it the first time k·G is needed and keep it on the EllipticCurve.

Mixed addition
    add_affine is add for when the second point is affine (Z = 1), which saves work: "madd-2007-bl" on
        https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html
    It has the same special cases as add (the first point infinity, P + P, P + (-P)), handled the same way.

How it plugs in
    In Point.__mul__: if self is the curve's G, use multiply with the curve's table; otherwise the ladder.
    (Comparing with == is fine: it's a few int comparisons.)

Like jacobian.py, this works on plain ints and tuples, not Point or EllipticCurve.'''

from crypto.ec import jacobian
from crypto.ec.jacobian import JacobianPoint

type AffinePoint = tuple[int, int]            # (x, y)
type Table = list[list[AffinePoint]]          # table[i][j] = (2j + 1)·16ⁱ·G

WINDOW: int = 4                               # bits per digit: base 2^WINDOW = 16


def digit_count(n: int, window: int = WINDOW) -> int:
    '''How many digits every scalar gets. k + n or k + 2n is below 3n, which has at most n.bit_length() + 2
    bits, so this many digits of window bits covers it.'''
    return (n.bit_length() + 2 + window - 1) // window


def recode(k: int, count: int, window: int = WINDOW) -> list[int]:
    '''k (odd, positive) as count signed odd digits, lowest first: k = Σ digits[i]·2^(window·i), each digit odd
    and between -(2^window - 1) and 2^window - 1.'''
    if k <= 0 or k % 2 == 0:
        raise ValueError('recode needs an odd, positive k')

    digits: list[int] = []
    for _ in range(count - 1):
        # k is odd, so k mod 2^(w+1) is odd and d is odd, in [-(2^w - 1), 2^w - 1]
        digit = (k % (1 << (window + 1))) - (1 << window)
        digits.append(digit)
        # k - d ≡ 2^w (mod 2^(w+1)), so dividing by 2^w leaves an odd number again
        k = (k - digit) >> window
    digits.append(k)  # what's left is the top digit: odd, and below 2^w when count is big enough

    if k >= 1 << window:
        raise ValueError(f'{count} digits are too few for this k')
    return digits


def build_table(gx: int, gy: int, a: int, p: int, count: int, window: int = WINDOW) -> Table:
    '''table[i][j] = (2j + 1)·2^(window·i)·G for i < count, j < 2^(window - 1), each as affine (x, y).'''
    table: Table = []
    base: JacobianPoint = jacobian.to_jacobian(gx, gy)  # 2^(window·i)·G for the current row i

    for _ in range(count):
        twice_base: JacobianPoint = jacobian.double(base, a, p)
        row: list[JacobianPoint] = []
        multiple: JacobianPoint = base  # 1·base, then 3·base, 5·base, ...
        for _ in range(1 << (window - 1)):
            row.append(multiple)
            multiple = jacobian.add(multiple, twice_base, a, p)
        table.append([_finite_affine(entry, p) for entry in row])

        for _ in range(window):  # the next row's base: 2^window times this one
            base = jacobian.double(base, a, p)

    return table


def _finite_affine(point: JacobianPoint, p: int) -> AffinePoint:
    '''to_affine for a point that can't be infinity: the table's entries are below n·G.'''
    affine = jacobian.to_affine(point, p)
    if affine is None:
        raise ValueError('a table entry came out as the point at infinity')
    return affine


def add_affine(p1: JacobianPoint, p2: AffinePoint, a: int, p: int) -> JacobianPoint:
    '''p1 + p2, where p2 is affine (Z = 1) and not infinity. p1 may be infinity, equal to p2, or -p2.
    madd-2007-bl: https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html#addition-madd-2007-bl'''
    X1, Y1, Z1 = p1
    x2, y2 = p2

    if Z1 % p == 0:  # infinity + p2
        return (x2, y2, 1)

    Z1Z1 = Z1 * Z1 % p
    U2 = x2 * Z1Z1 % p       # p2's x, scaled to p1's Z
    S2 = y2 * Z1 * Z1Z1 % p  # p2's y, scaled to p1's Z

    if U2 == X1 % p:        # same x: either the same point or each other's negative
        if S2 == Y1 % p:
            return jacobian.double(p1, a, p)  # P + P: the formula below would give infinity
        return jacobian.INFINITY              # P + (-P)

    H = (U2 - X1) % p
    HH = H * H % p
    I = 4 * HH % p
    J = H * I % p
    r = 2 * (S2 - Y1) % p
    V = X1 * I % p

    X3 = (r * r - J - 2 * V) % p
    Y3 = (r * (V - X3) - 2 * Y1 * J) % p
    Z3 = ((Z1 + H) ** 2 - Z1Z1 - HH) % p
    return X3, Y3, Z3


def multiply(k: int, table: Table, n: int, a: int, p: int, window: int = WINDOW) -> AffinePoint | None:
    '''k·G as affine (x, y), or None for infinity (k ≡ 0 mod n). Every k takes the same steps: one add_affine per
    digit.'''
    # k + n and k + 2n give the same point as k (n·G is infinity). n is odd, so exactly one of them is odd, which
    # the recoding needs; it also makes every k about the same length
    k %= n
    k = k + n if (k + n) % 2 == 1 else k + 2 * n

    result: JacobianPoint = jacobian.INFINITY
    for row, digit in zip(table, recode(k, len(table), window), strict=True):
        x, y = row[abs(digit) // 2]   # |digit|·16ⁱ·G: digit 1 is entry 0, 3 is entry 1, ...
        if digit < 0:
            y = -y % p                # -(x, y) = (x, -y)
        result = add_affine(result, (x, y), a, p)

    return jacobian.to_affine(result, p)
