'''Polynomials, vectors and matrices as types (FIPS 203, Sections 2.4.4 to 2.4.7), so K-PKE can be written
the way the standard writes it, t_hat = A_hat @ s_hat + e_hat, and so mixing up the two representations
is an error instead of wrong keys.

tests/test_ml_kem.py checks them (TestNtt and TestPolynomialClasses):

    Polynomial      256 coefficients mod Q, in the normal representation. + and - with another
                    Polynomial; .ntt() gives an NttPolynomial. Can't be multiplied.
    NttPolynomial   256 numbers mod Q, in the NTT representation. + and - with another NttPolynomial;
                    * with another NttPolynomial (MultiplyNTTs); .ntt_inverse() gives a Polynomial.
                    Has no .ntt(), so nothing can be transformed twice. bit_rev7 and
                    base_case_multiply are its helpers.
    Vector          k polynomials, all of one kind. + and -, .ntt(), .ntt_inverse() (each polynomial),
                    and v.dot(w), the sum of the k products (NTT only).
    Matrix          k rows, each a Vector of NttPolynomials. A @ v gives a Vector, A.transpose() a Matrix.

Rules the tests rely on: each class supports len(), indexing and iteration; == is True only for the same
type with the same contents; an operation between the wrong types raises TypeError; vectors of different
lengths raise ValueError; nothing changes the objects (or lists) it's given.'''

# Python Imports
from collections.abc import Iterable

# Local Imports
from crypto.ml_kem.parameters import ZETA, Q


class _Polynomial:
    def __init__(self, coefficients: Iterable[int]) -> None:
        self.coefficients = [coefficient % Q for coefficient in coefficients]

        if len(self) != 256:
            raise ValueError(f'Polynomial must have 256 coefficients, not {len(self)}')

    def __len__(self) -> int:
        '''Should always be 256.'''
        return len(self.coefficients)

    def __iter__(self):
        return iter(self.coefficients)

    def __getitem__(self, i: int) -> int:
        return self.coefficients[i]

    def _add(self, other):
        '''Does not check types.'''
        return type(self)([(self.coefficients[i] + other.coefficients[i]) % Q for i in range(256)])
    
    def _sub(self, other):
        '''Does not check types.'''
        return type(self)([(self.coefficients[i] - other.coefficients[i]) % Q for i in range(256)])



class Polynomial(_Polynomial):
    def __init__(self, coefficients: Iterable[int]) -> None:
        super().__init__(coefficients)

    def __repr__(self) -> str:
        return f'Polynomial<{self.coefficients[:10]}...>'

    def __add__(self, other):
        if type(self) != type(other):
            raise TypeError('Cannot add Polynomial with NttPolynomial')

        return self._add(other)
    
    def __sub__(self, other):
        if type(self) != type(other):
            raise TypeError('Cannot subtract NttPolynomial from Polynomial, or vice-versa.')

        return self._sub(other)

    def __mul__(self, other):
        raise TypeError('Multiplication between regular polynomials is not permiited. Only NttPolynomials can be multiplied.')

    def __eq__(self, other) -> bool:
        return (self.coefficients == other.coefficients) and (type(self) == type(other))

    def ntt(self):
        '''Algorithm 9, NTT: a polynomial to its NTT representation. Return a NttPolynomial'''
        f_hat = self.coefficients[:]
        i = 1
    
        length = 128
        while length >= 2:  # decreases by 1/2 each iter
    
            start = 0
            while start < 256:  # increases by start + 2*length each iter
                zeta = pow(ZETA, NttPolynomial.bit_rev7(i), Q)
                i += 1
    
                for j in range(start, start + length):
                    t = (zeta * f_hat[j + length]) % Q
                    f_hat[j + length] = (f_hat[j] - t) % Q
                    f_hat[j] = (f_hat[j] + t) % Q
    
                start = start + 2*length
    
            length //= 2
    
        return NttPolynomial(f_hat)



class NttPolynomial(_Polynomial):
    reverse_bit7_lookup = tuple(int(f'{i:07b}'[::-1], 2) for i in range(2**7)) # l = 128

    def __init__(self, coefficients: Iterable[int]) -> None:
        super().__init__(coefficients)

    def __repr__(self) -> str:
        return f'NttPolynomial<{self.coefficients[:10]}...>'

    def __add__(self, other):
        if type(self) != type(other):
            raise TypeError('Cannot add NttPolynomial with Polynomial')

        return self._add(other)
    
    def __sub__(self, other):
        if type(self) != type(other):
            raise TypeError('Cannot subtract NttPolynomial from Polynomial, or vice-versa.')

        return self._sub(other)

    def __eq__(self, other) -> bool:
        return (self.coefficients == other.coefficients) and (type(self) == type(other))

    @classmethod
    def bit_rev7(cls, i: int) -> int:
        '''BitRev7(i): the 7 bits of i in reverse order (Section 4.3). The NTT uses ZETA^BitRev7(k);
        work those 128 powers out once into a list, rather than every time.'''
        return cls.reverse_bit7_lookup[i]

    @classmethod
    def base_case_multiply(cls, a0: int, a1: int, b0: int, b1: int, gamma: int) -> tuple[int, int]:
        '''Algorithm 12, BaseCaseMultiply: (a0 + a1 X)(b0 + b1 X) mod (X^2 - gamma), as (c0, c1).'''
        c0 = a0*b0 + a1*b1 * gamma
        c1 = a0*b1 + a1*b0
        return c0, c1

    def __mul__(self, other):
        '''Algorithm 11, MultiplyNTTs: the product of two polynomials, both in the NTT representation.
        NTT^-1(multiply_ntts(NTT(f), NTT(g))) is f * g in Z_q[X]/(X^256 + 1).'''

        if type(self) != type(other):
            raise TypeError('Cannot multiply NttPolynomial with Polynomial')

        h_hat = [0] * len(self.coefficients)
    
        for i in range(128):
            h_hat[2*i], h_hat[2*i + 1] = self.base_case_multiply(
                self.coefficients[2*i], self.coefficients[2*i + 1],
                other.coefficients[2*i], other.coefficients[2*i + 1],
                ZETA**(2*self.bit_rev7(i) + 1)
            )
        
        return NttPolynomial(h_hat)

    def ntt_inverse(self):
        '''Algorithm 10, NTT^-1: back from the NTT representation. Ends by multiplying by 3303 (128^-1 mod Q).'''
        f = self.coefficients[:]
        i = 127
    
        length = 2
        while length <= 128: # increase by 2x each iter.
    
            start = 0
            while start < 256:  # increases by start + 2*length each iter
                zeta = pow(ZETA, self.bit_rev7(i), Q)
                i -= 1
                
                for j in range(start, start + length):
                    t = f[j]
                    f[j] = (t + f[j + length]) % Q
                    f[j + length] = (zeta * (f[j + length] - t)) % Q
    
                start = start + 2*length
    
            length *= 2
    
        return Polynomial([f_i * 3303 % Q for f_i in f])


class Vector:
    def __init__(self, polynomials: Iterable[_Polynomial]) -> None:
        self.polynomials = list(polynomials)

        if len({type(poly) for poly in self.polynomials}) != 1:
            raise TypeError('Polynomials types are not consistent. Provide all Polynomial, or all NttPolynomial.')

        self.poly_type = 'Polynomial' if isinstance(self[0], Polynomial) else 'NttPolynomial'

    def __repr__(self) -> str:
        return f'Length {len(self)} Vector of {self.poly_type}s'

    def __len__(self) -> int:
        return len(self.polynomials)

    def __iter__(self):
        return iter(self.polynomials)

    def __getitem__(self, i: int) -> _Polynomial:
        return self.polynomials[i]

    def __add__(self, other):
        return Vector([poly1 + poly2 for poly1, poly2 in zip(self, other, strict=True)])
    
    def __sub__(self, other):
        return Vector([poly1 - poly2 for poly1, poly2 in zip(self, other, strict=True)])

    def dot(self, other):
        '''Equation 2.14, u^T o v: multiply the vectors polynomial by polynomial (u[j] times v[j], with
        NttPolynomial's *) and add up the k products, giving a single polynomial. The matrix
        multiplications below are built from this.'''
        result = NttPolynomial([0] * 256)
        multiplied_vectors = [poly1 * poly2 for poly1, poly2 in zip(self, other, strict=True)]
    
        # Add up the multiplied vectors, polynomial by polynomial
        for polynomial in multiplied_vectors:
            result = result + polynomial
    
        return result

    def __eq__(self, other) -> bool:
        return all(poly1 == poly2 for poly1, poly2 in zip(self, other, strict=True))

    def ntt(self):
        '''Returns a new vector with each Polynomial converted to a NttPolynomial'''
        return Vector([poly.ntt() for poly in self])  # type: ignore

    def ntt_inverse(self):
        '''Returns a new vector with each NttPolynomial transformed back into a Polynomial'''
        return Vector([poly.ntt_inverse() for poly in self]) # type: ignore


class Matrix:
    def __init__(self, vectors: Iterable[Vector]) -> None:
        self.vectors = list(vectors)

    def __repr__(self) -> str:
        return f'Length {len(self)} Matrix of Vectors'

    def __len__(self) -> int:
        return len(self.vectors)

    def __iter__(self):
        return iter(self.vectors)

    def __getitem__(self, i):
        return self.vectors[i]

    def __matmul__(self, other):
        '''Perform a matrix multiplication between the matrix and a vector.'''
        return Vector([vector.dot(other) for vector in self])

    def transpose(self):
        '''Returns the transposed matrix as a new object.'''
        return Matrix([Vector([vector[i] for vector in self]) for i in range(len(self[0]))])

    



    

