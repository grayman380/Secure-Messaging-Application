# Test vectors

Official known-answer test vectors for the app's cryptography, downloaded on 2026-12-07. None of them has been edited. The large HQC files are gzipped; the tests read them as they are, and `gunzip -k` gives back the original files. The SHA-256 checksums are of the original, unzipped files, so you can check that a file matches its source.

## ML-KEM (`ml_kem/`), used by `tests/test_ml_kem.py`

NIST's ACVP test vectors for FIPS 203, from [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit `c719d09ba78c` (release v1.1.0.44, 2026-12-01). They're `gen-val/json-files/<folder>/internalProjection.json`, renamed after their folder.

| File | Contents | SHA-256 |
|---|---|---|
| `ML-KEM-keyGen-FIPS203.json` | 25 key pairs from seeds (d, z) for each parameter set | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203.json` | Encapsulation (25 per set), decapsulation including changed ciphertexts (10 per set), and the encapsulation and decapsulation key checks | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

In the decapsulation cases, `k` is always what decapsulation should return. For a changed ciphertext, that's the implicit rejection key J(z ‖ c). `testPassed` says which kind of case it is.

### Intermediate values (`ml_kem/intermediate/`)

One run of K-PKE.KeyGen, K-PKE.Encrypt and K-PKE.Decrypt (and the ML-KEM steps around them) for each parameter set, with every value along the way: rho, sigma, A, s, e, NTT(s), NTT(e), t, and so on. NIST's own intermediate values are for the draft standard only, so these come from C2SP's community test vectors, [c2sp.org/CCTV/ML-KEM](https://github.com/C2SP/CCTV/tree/main/ML-KEM) at commit `b88c4b206254` (`ML-KEM/intermediate/`), released under CC0. Polynomials, vectors and matrices are written with ByteEncode12 in hex, a matrix row by row.

They were made with the August 2023 draft of FIPS 203 (with the i/j order fix that's in the final standard). The draft worked out (rho, sigma) as G(d), where the final standard uses G(d || k), so d and everything that depends on it directly (rho, sigma, the full ek and dk from d) don't match the final standard. Every step from rho and sigma onward does: that was checked against the ACVP keys above. The tests therefore start from the file's rho and sigma, not from d.

| File | SHA-256 |
|---|---|
| `ML-KEM-512.txt` | `3cb7a5c2421d4ada68f61b9c26e6136a3436c320e0c016af7095dadb41217bf1` |
| `ML-KEM-768.txt` | `4cdeed48a917ec2825a49a03815c31692d51b4be0b6850a0abc56cb39bab1f84` |
| `ML-KEM-1024.txt` | `af15ceb9c7129a152e0a9d66caabe0567b566b949bacfe8349c6a3c4b46cb64a` |

## HQC (`hqc/`), used by `tests/test_hqc.py`

From the HQC team's reference implementation, [pqc-hqc/hqc](https://gitlab.com/pqc-hqc/hqc) at tag **v5.1.0** (commit `06567ccbad10`, 2026-10-26). That release matches the specification dated 2026-10-12, which is `crypto/HQC.specification.2026-10-12.pdf`. Each of `hqc-1/`, `hqc-3/` and `hqc-5/` contains:

| File | Source in the repository | Contents |
|---|---|---|
| `PQCkemKAT_32.rsp.gz` | `kats/ref/hqc-N/PQCkemKAT_32.rsp` | 100 known answers: seed, ek (pk), dk (sk), ciphertext, shared key |
| `intermediates_values.gz` | `kats/ref/hqc-N/intermediates_values` | One run of key generation, encapsulation and decapsulation, with the value of almost every variable along the way |
| `rs.tv.gz` | `kats/rs/hqc-N/rs.tv` | Reed-Solomon encoding and each step of decoding, 100 samples in each of 8 error scenarios |

The `.rsp` files were made with NIST's AES-256 CTR_DRBG (`lib/nist-rng/rng.c` in that repository): each case's seed seeds it, and key generation then asks it for seed_KEM (32 bytes), and encapsulation for m (k bytes), then the salt (16 bytes). `tests/known_answers.py` has a copy of that generator, `NistDrbg`. The intermediate values come from the generator seeded with the bytes 0 to 47, the same seed the KAT program uses to make the case seeds.

| File (unzipped) | SHA-256 |
|---|---|
| `hqc-1/PQCkemKAT_32.rsp` | `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e` |
| `hqc-3/PQCkemKAT_32.rsp` | `7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff` |
| `hqc-5/PQCkemKAT_32.rsp` | `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb` |
| `hqc-1/intermediates_values` | `03be64cc6b556347b982ba6f3e52aebb694a2b12def4c8856ac86d9b433b449c` |
| `hqc-3/intermediates_values` | `10c5f7aa37be8130ac87db0ee863f8c5f97b59103e384643dc7e21b6b1ac6c95` |
| `hqc-5/intermediates_values` | `9b1f4baae29a7f6661481e694d805789e40066ddf9b0cb186cc26d4491bb2dd8` |
| `hqc-1/rs.tv` | `745b727bbbd679649346d41e799bd8d07afd9fab1e955c5a4c8371786b41c2a3` |
| `hqc-3/rs.tv` | `57b316d844a53d47dcdc9ee6e120cbe30d815bec4ac0aa753d8c10d0dcc81f76` |
| `hqc-5/rs.tv` | `c84b656037b87e1d880ddbee6297a06bb23ebcf4a715da738835947c0be07785` |

NIST's HQC standard (FIPS 207) hadn't been published when these were downloaded. When it is, check whether it changes anything; if it does, replace these with its vectors.

## Elliptic curves (`ecc/`), used by `tests/test_elliptic_curves_nist.py`

| File | Source | Contents | SHA-256 |
|---|---|---|---|
| `KAS_ECC_CDH_PrimitiveTest.txt` | NIST CAVP, [ecccdhtestvectors.zip](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip) | 25 Diffie-Hellman shared secrets per curve, including P-224 to P-521 | `456068d3f8aad8ac62a03d19ed3173f00ad51f42b51aeab4753c20f30c01cf23` |
| `ECDSA-SigVer-FIPS186-5.json` | ACVP-Server (commit above), `gen-val/json-files/ECDSA-SigVer-FIPS186-5/internalProjection.json` | ECDSA signatures to verify, valid and invalid, for each curve and hash | `45f9e9425e68b099d9c029e0e75ec04e9cc5943b60fa24cdb4d5af778f350b63` |

ACVP's own Diffie-Hellman files only cover the P-192 curve, which the app doesn't use, so these come from the older CAVP download instead.
