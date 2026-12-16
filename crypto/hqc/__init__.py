'''
HQC (Hamming Quasi-Cyclic): the code-based post-quantum key encapsulation mechanism NIST chose as a
backup to ML-KEM. It stands on different mathematics (error-correcting codes rather than lattices),
so a breakthrough against one shouldn't touch the other.

The specification is crypto/HQC.specification.2026-10-12.pdf, the version that HQC's reference code
v5.1.0 implements and that the test vectors come from. NIST's standard (FIPS 207) wasn't out when this
was set up: once it is, check it against this. Each function names the section it implements.

The files, in the order to write them (each builds on the ones before):
    parameters.py     the parameter sets (Section 4.1): filled in
    hashes.py         the XOF and the hash functions G, H, I and J (Section 3.1)
    polynomials.py    vectors as polynomials mod X^n - 1: multiplying and truncating (Sections 3.2, 3.4)
    sampling.py       random vectors, and vectors with a fixed number of 1s (Section 3.3)
    gf.py             arithmetic in the field GF(2^8), for Reed-Solomon (Section 3.5)
    reed_solomon.py   the outer code: encoding and decoding (Section 3.5)
    reed_muller.py    the inner code, duplicated RM(1, 7) (Section 3.5)
    code.py           the two together: the concatenated code (Section 3.5)
    pke.py            HQC-PKE, the encryption scheme inside HQC (Section 3.6)
    kem.py            HQC-KEM itself (Section 3.7)

Conventions used throughout, which the tests rely on:
    - A vector of n bits is a Python int: bit i (v >> i & 1) is coordinate i, the coefficient of X^i.
      Adding two vectors is XOR (a ^ b). ints make the big polynomials quick to work with.
    - Turning a vector into bytes puts bit 0 in the lowest bit of the first byte (little-endian):
      v.to_bytes(size, 'little'). HQC's keys and ciphertexts store vectors this way.
    - Everything else (seeds, messages, codewords of Reed-Solomon symbols) is bytes.

Tests: tests/test_hqc.py, with the HQC team's test vectors in tests/vectors/hqc. Until a function is
written its tests are skipped; run them with ./venv/bin/python -m unittest tests.test_hqc -v
'''
