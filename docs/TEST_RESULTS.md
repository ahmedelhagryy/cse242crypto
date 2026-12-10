# Test Results

This file is **generated** by `scripts/gen_test_results.py`; do not edit it by hand.

## Environment

- Python: `3.14.10`
- Command: `python -m pytest -q` (run from the repository root)
- Generated: 2026-12-10 22:45:35 EET
- Output: `docs/TEST_RESULTS.md`

## Summary

| Metric | Count |
|---|---|
| Tests collected | 613 |
| Passed | 613 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Suite time | 114.88 s |

## Tests per file

| Test file | Tests | Passed | Failed | Errors | Skipped | Time (s) |
|---|---:|---:|---:|---:|---:|---:|
| `tests/test_aes.py` | 41 | 41 | 0 | 0 | 0 | 1.32 |
| `tests/test_filetool.py` | 72 | 72 | 0 | 0 | 0 | 61.40 |
| `tests/test_gf256.py` | 24 | 24 | 0 | 0 | 0 | 0.30 |
| `tests/test_hmac.py` | 74 | 74 | 0 | 0 | 0 | 2.56 |
| `tests/test_modes.py` | 104 | 104 | 0 | 0 | 0 | 35.87 |
| `tests/test_numtheory.py` | 34 | 34 | 0 | 0 | 0 | 0.17 |
| `tests/test_rsa.py` | 85 | 85 | 0 | 0 | 0 | 8.42 |
| `tests/test_rules.py` | 132 | 132 | 0 | 0 | 0 | 0.05 |
| `tests/test_sha256.py` | 47 | 47 | 0 | 0 | 0 | 4.79 |
| **Total** | **613** | **613** | **0** | **0** | **0** | **114.88** |

## Official vectors in `tests/vectors.py`

The rows below are read from `tests/vectors.py`; the script never duplicates their values by hand. The consuming test file is the file that iterates `VECTORS` for that module.

| ID | Module | Source | Description | Consumed by |
|---|---|---|---|---|
| `V1-NT-EGCD-240-46` | numtheory | AGENTS.md section 5; elementary extended-Euclid identity | egcd(240,46) = (2,-9,47), with 240*(-9)+46*47 = 2 | `tests/test_numtheory.py` |
| `V1-NT-MODINV-3-11` | numtheory | AGENTS.md section 5; elementary modular inverse | modinv(3,11) = 4 because 3*4 = 12 = 1 (mod 11) | `tests/test_numtheory.py` |
| `V1-NT-MODEXP-4-13-497` | numtheory | AGENTS.md section 5; square-and-multiply example | modexp(4,13,497) = 445 | `tests/test_numtheory.py` |
| `V1-NT-CRT-2-3-2` | numtheory | AGENTS.md section 5; classic CRT example | CRT residues (2,3,2) modulo (3,5,7) = 23 | `tests/test_numtheory.py` |
| `V1-NT-PRIMES` | numtheory | AGENTS.md section 5; known primes and Mersenne primes | small primes and the Mersenne primes 2^61-1 and 2^127-1 | `tests/test_numtheory.py` |
| `V1-NT-COMPOSITES` | numtheory | AGENTS.md section 5; composites and edge values | non-prime edge values and small composites | `tests/test_numtheory.py` |
| `V1-NT-CARMICHAEL` | numtheory | AGENTS.md section 5; known Carmichael numbers | Carmichael numbers must be rejected by Miller-Rabin | `tests/test_numtheory.py` |
| `V1-NT-STRONG-PSEUDOPRIMES` | numtheory | AGENTS.md section 5; strong pseudoprimes to base 2 | strong pseudoprimes must be rejected by random-base Miller-Rabin | `tests/test_numtheory.py` |
| `V1-GF-MUL-57-83` | gf256 | FIPS 197 Section 4.2.1, example {57}*{83}={c1} | gf_mul(0x57, 0x83) = 0xc1 | `tests/test_gf256.py` |
| `V1-GF-MUL-57-13` | gf256 | FIPS 197 Section 4.2.1, example {57}*{13}={fe} | gf_mul(0x57, 0x13) = 0xfe | `tests/test_gf256.py` |
| `V1-GF-INV` | gf256 | FIPS 197 Section 4.2 and Figure 7 (inverse used by the S-box) | gf_inv(0)=0, gf_inv(1)=1, gf_inv(2)=0x8d, gf_inv(0x53)=0xca | `tests/test_gf256.py` |
| `V1-AES-SBOX` | aes | FIPS 197 Figure 7 (S-box) | S-box sanity anchors S[00]=63, S[01]=7c, S[53]=ed, S[ff]=16 | `tests/test_aes.py` |
| `V1-AES-APP-B` | aes | FIPS 197 Appendix B (AES-128 cipher example) | encrypt 3243f6a8...0734 under 2b7e1516...4f3c | `tests/test_aes.py` |
| `V1-AES-APP-C1` | aes | FIPS 197 Appendix C.1 (AES-128 cipher example) | encrypt 00112233...eeff under 00010203...0e0f | `tests/test_aes.py` |
| `V1-AES-EXPAND-A1` | aes | FIPS 197 Appendix A.1 (AES-128 key expansion) | 11 round keys; words 40..43 are d014f9a8 c9ee2589 e13f0cc8 b6630ca6 | `tests/test_aes.py` |
| `V1-CBC-SP800-38A-F2` | modes | NIST SP 800-38A Appendix F.2.1/F.2.2 (CBC-AES128) | four-block CBC-AES128 encrypt/decrypt vector with no padding | `tests/test_modes.py` |
| `V1-CTR-SP800-38A-F5` | modes | NIST SP 800-38A Appendix F.5.1/F.5.2 (CTR-AES128) | four-block CTR-AES128 encrypt/decrypt vector | `tests/test_modes.py` |
| `V1-PKCS7-RFC5652` | modes | RFC 5652 Section 6.3 (padding definition; derived examples) | PKCS#7 block size 16: empty, 3-byte and 16-byte inputs | `tests/test_modes.py` |
| `V1-SHA256-EMPTY` | sha256 | FIPS 180-4 / NIST SHA-256 example set (empty message) | SHA-256 of the empty message | `tests/test_sha256.py` |
| `V1-SHA256-ABC` | sha256 | FIPS 180-4 Appendix B, Example 1 (one-block message 'abc') | SHA-256 of the ASCII string 'abc' | `tests/test_sha256.py` |
| `V1-SHA256-56BYTE` | sha256 | FIPS 180-4 / NIST SHA-256 two-block example message | SHA-256 of the 56-byte message 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq' | `tests/test_sha256.py` |
| `V1-SHA256-112BYTE` | sha256 | FIPS 180-4 Appendix B, Example 2 (two-block message) | SHA-256 of the 112-byte message beginning 'abcdefghbcdefghi' and ending 'mnopqrstnopqrstu' | `tests/test_sha256.py` |
| `V1-SHA256-MILLION-A` | sha256 | FIPS 180-4 / NIST SHA-256 example (1,000,000 repetitions of 'a') | SHA-256 of one million ASCII 'a' bytes | `tests/test_sha256.py` |
| `V1-HMAC-RFC4231-1` | mac | RFC 4231 Section 4.2, test case 1 | HMAC-SHA-256, 20-byte 0x0b key, 'Hi There' | `tests/test_hmac.py` |
| `V1-HMAC-RFC4231-2` | mac | RFC 4231 Section 4.3, test case 2 | HMAC-SHA-256, key 'Jefe', 'what do ya want for nothing?' | `tests/test_hmac.py` |
| `V1-HMAC-RFC4231-3` | mac | RFC 4231 Section 4.4, test case 3 | HMAC-SHA-256, 20-byte 0xaa key, 50-byte 0xdd message | `tests/test_hmac.py` |
| `V1-HMAC-RFC4231-4` | mac | RFC 4231 Section 4.5, test case 4 | HMAC-SHA-256, 25-byte sequential key, 50-byte 0xcd message | `tests/test_hmac.py` |
| `V1-HMAC-RFC4231-6` | mac | RFC 4231 Section 4.7, test case 6 | HMAC-SHA-256, 131-byte 0xaa key (larger than block size), 'Test Using Larger Than Block-Size Key - Hash Key First' | `tests/test_hmac.py` |
| `V1-HMAC-RFC4231-7` | mac | RFC 4231 Section 4.8, test case 7 | HMAC-SHA-256, 131-byte 0xaa key and a 152-byte message, both larger than the 64-byte block size | `tests/test_hmac.py` |
| `V1-RSA-TEXTBOOK-61-53-17` | rsa | AGENTS.md section 5; elementary textbook RSA example (p=61, q=53, e=17, d=2753), cross-checked with modular exponentiation | Textbook RSA raw encryption with n=3233: m=65 -> c=2790. The tests also check all 3233 messages and the lambda-form exponent 413 = 2753 mod lcm(60, 52) | `tests/test_rsa.py` |
| `V1-RSA-DIGESTINFO-SHA256` | rsa | RFC 8017 Section 9.2 step 1 and Appendix B.1 (DigestInfo DER for SHA-256, OID 2.16.840.1.101.3.4.2.1) | EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-256: 19 bytes before the digest, tLen=51 and minimum modulus length k=62 bytes | `tests/test_rsa.py` |

Total vectors declared: **31**. Source documents declared: 8.

## CI

CI results are taken from GitHub Actions and are not generated by this script. Check the workflow run for the commit under test; do not copy a result into this file by hand.
