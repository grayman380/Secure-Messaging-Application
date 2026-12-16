'''
ML-KEM (FIPS 203): the lattice-based post-quantum key encapsulation mechanism, formerly Kyber.
The standard is crypto/NIST.FIPS.203.pdf; each function names the algorithm or equation it implements.

The files, in the order to write them (each builds on the ones before):
    parameters.py  the parameter sets (Section 8): filled in
    hashes.py      H, J, G, PRF and XOF (Section 4.1)
    encoding.py    BitsToBytes, BytesToBits, ByteEncode, ByteDecode, Compress, Decompress (Sections 4.2.1, 4.2.2)
    sampling.py    SampleNTT and SamplePolyCBD (Section 4.2.2)
    polynomials.py Polynomial, NttPolynomial, Vector and Matrix: the number-theoretic transform,
                   multiplying in it (Section 4.3), and arithmetic with vectors and matrices (Section 2.4.7)
    k_pke.py       K-PKE, the encryption scheme inside ML-KEM (Section 5)
    kem.py         ML-KEM itself (Sections 6 and 7)

Conventions used throughout, which the tests rely on:
    - The building blocks (encoding.py, sampling.py) work on plain lists: a polynomial is a list of
      N = 256 ints, coefficient i at index i, each in range(Q).
    - K-PKE works with the classes in polynomials.py, which keep the normal and NTT representations
      apart; see that file.
    - Byte strings are bytes. Bits (BitsToBytes, BytesToBits) are lists of 0s and 1s.

Tests: tests/test_ml_kem.py, with NIST's ACVP vectors in tests/vectors/ml_kem. Until a function is
written its tests are skipped; run them with ./venv/bin/python -m unittest tests.test_ml_kem -v
'''
