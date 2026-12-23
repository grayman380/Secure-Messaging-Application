# Python Imports
import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from math import ceil
from typing import NamedTuple, Self

# Local Imports
from crypto.aes.aes import aes_decrypt, aes_encrypt
from crypto.ec import fixed_base, jacobian
from crypto.helpful_functions import bytes_to_int, int_to_bytes, modsqrt


class CurveParameters(NamedTuple):
    p: int
    a: int
    b: int
    Gx: int
    Gy: int
    n: int
    h: int
    hash: Callable

P224 = CurveParameters(
    p=26959946667150639794667015087019630673557916260026308143510066298881,
    a=26959946667150639794667015087019630673557916260026308143510066298878,
    b=18958286285566608000408668544493926415504680968679321075787234672564,
    Gx=19277929113566293071110308034699488026831934219452440156649784352033,
    Gy=19926808758034470970197974370888749184205991990603949537637343198772,
    n=26959946667150639794667015087019625940457807714424391721682722368061,
    h=1,
    hash=hashlib.sha3_256
)

P256 = CurveParameters(
    p=115792089210356248762697446949407573530086143415290314195533631308867097853951,
    a=115792089210356248762697446949407573530086143415290314195533631308867097853948,
    b=41058363725152142129326129780047268409114441015993725554835256314039467401291,
    Gx=48439561293906451759052585252797914202762949526041747995844080717082404635286,
    Gy=36134250956749795798585127919587881956611106672985015071877198253568414405109,
    n=115792089210356248762697446949407573529996955224135760342422259061068512044369,
    h=1,
    hash=hashlib.sha3_256
)

P384 = CurveParameters(
    p=39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112319,
    a=39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112316,
    b=27580193559959705877849011840389048093056905856361568521428707301988689241309860865136260764883745107765439761230575,
    Gx=26247035095799689268623156744566981891852923491109213387815615900925518854738050089022388053975719786650872476732087,
    Gy=8325710961489029985546751289520108179287853048861315594709205902480503199884419224438643760392947333078086511627871,
    n=39402006196394479212279040100143613805079739270465446667946905279627659399113263569398956308152294913554433653942643,
    h=1,
    hash=hashlib.sha3_384
)

P521 = CurveParameters(
    p=6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151,
    a=6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057148,
    b=1093849038073734274511112390766805569936207598951683748994586394495953116150735016013708737573759623248592132296706313309438452531591012912142327488478985984,
    Gx=2661740802050217063228768716723360960729859168756973147706671368418802944996427808491545080627771902352094241225065558662157113545570916814161637315895999846,
    Gy=3757180025770020463545507224491183603594455134769762486694567779615544477440556316691234405012945539562144444537289428522585666729196580810124344277578376784,
    n=6864797660130609714981900799081393217269435300143305409394463459185543183397655394245057746333217197532963996371363321113864768612440380340372808892707005449,
    h=1,
    hash=hashlib.sha3_512
)

brainpoolP256r1 = CurveParameters(
    p=76884956397045344220809746629001649093037950200943055203735601445031516197751,
    a=56698187605326110043627228396178346077120614539475214109386828188763884139993,
    b=17577232497321838841075697789794520262950426058923084567046852300633325438902,
    Gx=63243729749562333355292243550312970334778175571054726587095381623627144114786,
    Gy=38218615093753523893122277964030810387585405539772602581557831887485717997975,
    n=76884956397045344220809746629001649092737531784414529538755519063063536359079,
    h=1,
    hash=hashlib.sha3_256
)

brainpoolP256k1 = CurveParameters(
    p=115792089237316195423570985008687907853269984665640564039457584007908834671663,
    a=0,
    b=7,
    Gx=55066263022277343669578718895168534326250603453777594175500187360389116729240,
    Gy=32670510020758816978083085130507043184471273380659243275938904335757337482424,
    n=115792089237316195423570985008687907852837564279074904382605163141518161494337,
    h=1,
    hash=hashlib.sha3_256
)

Curve25519 = CurveParameters(
    p=57896044618658097711785492504343953926634992332820282019728792003956564819949,
    a=486662,
    b=1,
    Gx=9,
    Gy=14781619447589544791020593568409986887264606134616475288964881837755586237401,
    n=7237005577332262213973186563042994240857116359379907606001950938285454250989,
    h=8,
    hash=hashlib.sha3_256
)

CURVES = {"P-224": P224, "P-256": P256, "P-384": P384, "P-521": P521,
          "brainpoolP256r1": brainpoolP256r1, "brainpoolP256k1": brainpoolP256k1, "Curve25519": Curve25519}

type AnyPoint = Point | InfinitePoint   # Python 3.12 alias; names can come later in the file

@dataclass(frozen=True)
class Point:
    # The dataclass writes __init__(self, x, y, curve) from these fields, then calls __post_init__
    x: int
    y: int
    curve: 'EllipticCurve'

    def __post_init__(self) -> None:
        if not (0 <= self.x < self.curve.p and 0 <= self.y < self.curve.p) or \
           not self.curve.is_point_on_curve(self):
            raise ValueError('Given x and y for point are not on the given curve.')


    def __eq__(self, other: AnyPoint) -> bool:
        if other is INF_POINT:
            return False

        if not isinstance(other, Point):
            return NotImplemented
        
        return (self.x == other.x) and (self.y == other.y) and (self.curve == other.curve)

    def __repr__(self) -> str:
        return f'Point(x={self.x}, y={self.y}, curve={self.curve.name})'

    def __hash__(self) -> int:
        # Points that are equal must hash the same. Curves are equal when their names are (EllipticCurve.__eq__),
        # so hash the curve's name, not the curve object
        return hash((self.x, self.y, self.curve.name))

    def __add__(self, other: AnyPoint) -> AnyPoint:
        # If other is INF, we return ourselves. No need to check if we're INF. That case is handled in InfinitePoint.
        if isinstance(other, InfinitePoint):
            return self

        if self.curve != other.curve:
            raise ValueError('Cannot add points from different curves.')

        # If the x values are the same, and the y values are on equal and opposite sides of the x-axis, the result
        # is the point at infinity.
        if self.curve.equal_mod_p(self.x, other.x) and self.curve.equal_mod_p(self.y, -other.y):
            return INF_POINT

        # If p1 == p2
        if self.curve.equal_mod_p(self.x, other.x) and self.curve.equal_mod_p(self.y, other.y):
            # implicit derivation of curve equation
            l: int = self.curve.reduce_mod_p((3 * self.x**2 + self.curve.a) * self.curve.inverse_mod_p(2 * self.y))
        else:
            l: int = self.curve.reduce_mod_p((self.y - other.y) * self.curve.inverse_mod_p(self.x - other.x))  # basic slope equation (rise/run)

        v: int = self.curve.reduce_mod_p(self.y - l*self.x)
        new_x: int = self.curve.reduce_mod_p(l**2 - self.x - other.x)
        new_y: int = self.curve.reduce_mod_p(-l*new_x - v)

        return Point(new_x, new_y, self.curve)

    @staticmethod
    def _bits_high_to_low(n: int, width: int | None = None):
        if n < 0:
            raise ValueError("Only non-negative integers are supported")
        # Default to the minimum number of bits needed to represent n (at least 1)
        num_bits = width if width is not None else max(n.bit_length(), 1)

        for shift in range(num_bits - 1, -1, -1):
            yield (n >> shift) & 1

    def _montogomery_ladder(self, k: int) -> AnyPoint:
        # Make every scalar the same length before the ladder starts.
        # Multiplying by k + n gives the same point as multiplying by k, because n·P is infinity.
        k += self.curve.n
        if k.bit_length() <= self.curve.n.bit_length():
            k += self.curve.n

        R0: jacobian.JacobianPoint = jacobian.INFINITY
        R1 = jacobian.to_jacobian(self.x, self.y)

        for bit in self._bits_high_to_low(k):
            if bit == 0:
                R1 = jacobian.add(R0, R1, self.curve.a, self.curve.p)
                R0 = jacobian.double(R0, self.curve.a, self.curve.p)
            else:
                R0 = jacobian.add(R0, R1, self.curve.a, self.curve.p)
                R1 = jacobian.double(R1, self.curve.a, self.curve.p)
        
        affine_R0 = jacobian.to_affine(R0, self.curve.p)
        return Point(affine_R0[0], affine_R0[1], self.curve) if affine_R0 is not None else INF_POINT

    def __mul__(self, k: int) -> AnyPoint:
        '''Multiplies on the elliptic curve (scalar * point)'''
        if self == self.curve.G:  # keygen, signing, ECIES's R: use the table of multiples of G
            affine = fixed_base.multiply(k, self.curve.g_table(), self.curve.n, self.curve.a, self.curve.p)
            return Point(affine[0], affine[1], self.curve) if affine is not None else INF_POINT

        # Else use normal calculation
        return self._montogomery_ladder(k)

    __rmul__ = __mul__  # so k * point works as well as point * k

    def compress(self) -> int:
        '''Compresses the point into a single integer'''
        x_bytes: bytes = self.x.to_bytes(self.curve.byte_point_length, 'big')
        prefix: bytes = b'\x02' if self.y % 2 == 0 else b'\x03'
        return bytes_to_int(prefix + x_bytes)

    @classmethod
    def decompress(cls, compressed_point: int | bytes, curve: 'EllipticCurve') -> 'Point':
        '''Decompresses the point from a single integer. Returns a Point object.'''
        if isinstance(compressed_point, int):
            compressed_point_bytes: bytes = compressed_point.to_bytes(curve.byte_point_length + 1, 'big')
        else:
            compressed_point_bytes: bytes = compressed_point

        prefix: bytes = bytes([compressed_point_bytes[0]])
        x: int = bytes_to_int(compressed_point_bytes[1:])  # ignores the prefix
        y: int = modsqrt(pow(x, 3, curve.p) + curve.a*x + curve.b, curve.p)

        # pick whichever square root's parity matches the prefix, odd for 03 and even for 02.
        point = cls(x, y, curve) if (prefix == b'\x03') == y & 1 else cls(x, curve.p - y, curve)

        return point


class InfinitePoint:

    def __add__(self, other: AnyPoint) -> AnyPoint:
        return other

    def __mul__(self, k: int) -> Self:
        return self

    __rmul__ = __mul__  # so k * point works as well as point * k

INF_POINT = InfinitePoint()


def finite(point: AnyPoint) -> Point:
    '''Returns the point, typed as a Point. Raises if it's infinity: for where the maths says it can't be.'''
    if isinstance(point, InfinitePoint):
        raise ValueError('Unexpected point at infinity')  # noqa: TRY004
    return point


class EllipticCurveKeys:
    '''Holds information for elliptic curve keys.
    Will learn how to do compressed keys and montgomery
    ladder shit at some point. No idea what that means right now'''

    def __init__(self, compressed_public: int | bytes, private: int | bytes, ec) -> None:
        self.ec = ec
        self.compressed_public: int = bytes_to_int(compressed_public) if isinstance(compressed_public, bytes) \
                                                                      else compressed_public
        self.public = Point.decompress(compressed_public, ec)
        self.private: int = bytes_to_int(private) if isinstance(private, bytes) else private

    def __repr__(self):
        return f'Public Key: {self.compressed_public_key_as_bytes()}'

    def compressed_public_key_as_bytes(self) -> bytes:
        return self.compressed_public.to_bytes(self.ec.cpwps, 'big')

    def public_key_as_bytes(self) -> tuple[bytes, bytes]:
        '''Returns the public key as a tuple of bytes instrad of ints'''
        return (self.public.x.to_bytes(self.ec.byte_point_length, 'big'),
                self.public.y.to_bytes(self.ec.byte_point_length, 'big'))

    def private_key_as_bytes(self) -> bytes:
        return self.private.to_bytes(self.ec.byte_point_length, 'big')


_G_TABLES: dict[str, fixed_base.Table] = {}  # curve name -> table, filled in by EllipticCurve.g_table


class EllipticCurve:
    def __init__(self, name) -> None:
        if name not in CURVES:
            raise ValueError('Curve Name Not Found')

        parameters = CURVES[name]

        # Curve Parameters
        self.name = name
        self.p: int = parameters.p
        self.a: int = parameters.a
        self.b: int = parameters.b

        # Generator Point
        self.G = Point(parameters.Gx, parameters.Gy, self)

        # Order and Cofactor
        self.n: int = parameters.n
        self.h: int = parameters.h
        self.hash: Callable = parameters.hash

        # Misc
        self.kdf_name: str = 'sha3_256'
        self.byte_point_length = self.calculate_byte_point_length()
        self.cpwps: int = self.byte_point_length + 1  # comp_point_with_prefix_size
        self.signature_size: int = self.byte_point_length * 2

    def g_table(self) -> fixed_base.Table:
        '''The table of multiples of G that fixed_base.multiply uses. Built the first time it's needed (10-80 ms) and
        then shared by every EllipticCurve object for this curve, since the app makes a new one per connection.'''
        if self.name not in _G_TABLES:
            _G_TABLES[self.name] = fixed_base.build_table(self.G.x, self.G.y, self.a, self.p,
                                                          fixed_base.digit_count(self.n))
        return _G_TABLES[self.name]

    def __eq__(self, other) -> bool:
        return self.name == other.name

    def generate_key_pair(self) -> EllipticCurveKeys:
        '''Generates a cryptographically random public-private key pair on th elliptic curve'''
        private_key = secrets.randbelow(self.n - 1) + 1

        public_key: Point = finite(self.G * private_key)
        compressed_public_key: int = public_key.compress()

        return EllipticCurveKeys(compressed_public_key, private_key, self)

    def sign(self, document: bytes, priv_key: int) -> bytes:
        '''ECDSA (Signing): Follows steps from
        https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm'''

        # Step 1: Calculate e = HASH(m), with the output converted to an integer.
        digest: bytes = self.hash(document).digest()
        e: int = bytes_to_int(digest)

        # Step 2: Let z be the Ln leftmost bits of e, where Ln is the bit length of the group order n.
        z: int = e >> max(0, 8 * len(digest) - self.n.bit_length())

        while True:
            k: int
            # Step 3: Select a cryptographically secure random integer k from [1, n-1].
            while (k := secrets.randbelow(self.n)) == 0:  # ensures k != 0
                continue

            # Step 4: Calculate the curve point (x1, y1) = k*G
            x1: int = finite(self.G * k).x

            # Step 5: Calculate r = x1 mod n. If r = 0, go back to step 3
            r: int = x1 % self.n
            if r == 0:
                continue  # go back to step 3

            # Step 6: Calculate s = k^-1 * (z + r*priv_key) mod n. If s = 0, go back to step 3
            inverse_k: int = pow(k, -1, self.n)
            s: int = inverse_k * (z + (priv_key * r) % self.n) % self.n

            if s == 0:
                continue  # go back to step 3

            break  # else, done

        # Append r and s for practical transport reasons
        return r.to_bytes(self.byte_point_length, 'big') + s.to_bytes(self.byte_point_length, 'big')

    def verify(self, signature: bytes, document: bytes, public_key: Point) -> bool:
        '''ECDSA (Verifying): Follows steps from
        https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm'''

        if self.name in ['Curve25519']:
            raise ValueError('Cannot use Curve25519 for ECDSA')

        if len(signature) != self.signature_size:
            return False

        # Step 1: Verify that r and s are integers in [1,n-1]. If not, the signature is invalid.
        r: int = bytes_to_int(signature[:self.byte_point_length])
        s: int = bytes_to_int(signature[self.byte_point_length:])

        if not (0 < r < self.n and 0 < s < self.n):
            return False

        # Step 2: Calculate e = HASH(m), with the output converted to an integer.
        digest: bytes = self.hash(document).digest()
        e: int = bytes_to_int(digest)

        # Step 3: Let z be the Ln leftmost bits of e, where Ln is the bit length of the group order n.
        z: int = e >> max(0, 8 * len(digest) - self.n.bit_length())

        # Step 4: Calculate u1 = z*s^-1 mod n and u2 = r*s^-1 mod n
        inverse_s: int = pow(s, -1, self.n)
        u1: int = (z * inverse_s) % self.n
        u2: int = (r * inverse_s) % self.n

        # Step 5: Calculate the curve point (x1, y1) = u1*G + u2*public_key.
        #         If (x1, y1) = point at infinity, the signature is invalid
        point = u1 * self.G + u2 * public_key
        if isinstance(point, InfinitePoint):
            return False

        # Step 6: The signature is valid if r equiv x1 mod n, invalid otherwise.
        return r == point.x % self.n

    def encrypt(self, data: bytes, receiver_public_key: Point) -> bytes:
        '''Uses ECIES (encryption), as outlined in:
        https://en.wikipedia.org/wiki/Integrated_Encryption_Scheme'''

        # Step 1: Generate a random number r in [1, n-1] and calculates big_r = rG
        r = secrets.randbelow(self.n - 1) + 1
        big_r: Point = finite(self.G * r)

        # Step 2: Derive a shared secret big_s = Px, where point = (Px, Py) = rKb (an point != O)
        big_s: int = finite(receiver_public_key * r).x

        # Step 3: Use a KDF to derive a symmetric key k = KDF(big_s) (don't need MAC key)
        k: bytes = hashlib.pbkdf2_hmac(self.kdf_name, int_to_bytes(big_s), int_to_bytes(big_r.compress()), 10)

        # Step 4: Encrypt the message c = E(k, m)
        # Step 5: Compute the tag of encrypted message (done inside encrypt function)
        # output = d || c
        d_and_c: bytes = aes_encrypt(data, k)

        # Step 6: Return big_r || d || c
        return (big_r.x.to_bytes(self.byte_point_length, 'big') +
                big_r.y.to_bytes(self.byte_point_length, 'big') + d_and_c)

    def decrypt(self, input_data: bytes, receiver_keys: EllipticCurveKeys) -> bytes:
        '''Uses ECIES (decryption), as outlined in:
        https://en.wikipedia.org/wiki/Integrated_Encryption_Scheme'''

        # Step 0: Seperate the inputs
        big_r = Point(bytes_to_int(input_data[:self.byte_point_length]),
                     bytes_to_int(input_data[self.byte_point_length:self.byte_point_length*2]),
                     self)
        c: bytes = input_data[self.byte_point_length*2:]  # includes mac

        # Step 1: Derive the shared secret big_s = Px, where point = (Px, Py) = kbR
        # (it is the same as the one Alice derived because point = kbR = kbrG = rkbG = rKb)
        big_s: int = finite(big_r * receiver_keys.private).x

        # Step 2: Derive key the same way the encryptor did: k = KDF(big_s)
        k: bytes = hashlib.pbkdf2_hmac(self.kdf_name, int_to_bytes(big_s), int_to_bytes(big_r.compress()), 10)

        # Step 3: Use the MAC to check the tag, procced if d = tag (done inside decrypt)
        # Step 4: Use symmetric decryption scheme to decrypt the message m = E^-1(k, c)
        return aes_decrypt(c, k)


    def encode_point(self, point: AnyPoint) -> bytes:
        '''Encodes a point on the curve as bytes'''
        return finite(point).compress().to_bytes(self.cpwps, 'big')

    def decode_point(self, encoded_point: bytes) -> Point:
        '''Decodes a point of the curve from bytes'''
        return Point.decompress(encoded_point, self)

    # Helper Functions
    def is_point_on_curve(self, point: Point):
        return self.equal_mod_p(point.y**2, point.x**3 + self.a*point.x + self.b)

    def get_key_length(self):
        '''Returns the key length, based on point, the field size'''
        return self.p.bit_length()

    def reduce_mod_p(self, x: int) -> int:
        '''Saves us from using the mod operator. Cleaner'''
        return x % self.p

    def equal_mod_p(self, x: int, y: int) -> bool:
        '''Tests if two given integers are equal mod point'''
        return self.reduce_mod_p(x - y) == 0

    def inverse_mod_p(self, x: int) -> int:
        '''Finds the inverse of the given x mod point'''
        if self.reduce_mod_p(x) == 0:
            raise ValueError('No modular inverse of x mod point')
        return pow(x, -1, self.p)

    def calculate_byte_point_length(self) -> int:
        return ceil(self.p.bit_length() / 8)

    @staticmethod
    def generate_keys_for_all_curves() -> dict[str, dict[str, int]]:
        '''Generates a key pair for each curve detailed in this application.'''
        ec: EllipticCurve
        keys: EllipticCurveKeys
        sizes: list[str] = ['P-224', 'P-256', 'P-384', 'P-521']
        key_dict: dict[str, dict[str, int]] = {}

        # Generate new keys for each size
        for size in sizes:
            ec = EllipticCurve(size)
            keys = ec.generate_key_pair()

            key_dict[size] = {'CompressedPublic': keys.compressed_public, 'Private': keys.private}

        return key_dict

