# Test results

This file records the final verification state of `cse242crypto`. Every number
below comes from a run on the commit named in each section; no result is
estimated. The commands are included so the table can be reproduced on any
machine with the development dependencies installed.

- Repository: `https://github.com/ahmedelhagryy/cse242crypto`
- Last code-bearing commit: `d409df0` (tag `phase-6`), 2026-12-09
- Local interpreter: CPython **3.14.10** (development venv)
- CI interpreters: CPython **3.10, 3.11 and 3.12**

## Summary

| Check | Command | Result |
|---|---|---|
| Full test suite | `python -m pytest -q` | **594 passed**, 0 failed, 3 slow (119 s) |
| AST rule checker | `python -m pytest -q tests/test_rules.py` | **132 passed** (0.14 s) |
| Collected tests | `python -m pytest --collect-only -q` | 594 collected from 9 files |
| Official vectors | `tests/vectors.py` | 31 vectors, each with its source comment |
| CI (3.10/3.11/3.12) | GitHub Actions | success on all three versions |

The full suite includes `tests/test_rules.py`, so the 594 total contains the
132 rule checks. The rule count is listed separately because the CI workflow
also invokes the checker explicitly.

## Per-module test counts

Produced with `python -m pytest --collect-only -q <file>`:

| Test file | Tests | Level mix |
|---|---:|---|
| `tests/test_numtheory.py` | 34 | V1–V4 for `egcd`, `modinv`, `modexp`, `is_probable_prime`, `gen_prime`, `crt` |
| `tests/test_gf256.py` | 24 | V1–V4 for `gf_mul`, `gf_inv`, exhaustively checked field laws |
| `tests/test_aes.py` | 41 | V1–V4 for key expansion, block encryption/decryption, S-box |
| `tests/test_modes.py` | 104 | V1–V4 for PKCS#7, CBC and CTR |
| `tests/test_sha256.py` | 47 | V1–V4 for SHA-256 (one-shot and incremental) |
| `tests/test_hmac.py` | 74 | V1–V4 for HMAC-SHA256 (one-shot and incremental) |
| `tests/test_rsa.py` | 85 | V1–V4 for key generation, raw RSA, CRT and PKCS#1 v1.5 |
| `tests/test_filetool.py` | 53 | V1–V4 for the container, commands, CLI and interactive mode |
| `tests/test_rules.py` | 132 | AST enforcement of the project's coding rules |
| **Total** | **594** | |

## Official vectors

`tests/vectors.py` holds 31 vectors, grouped as follows. Each entry carries a
`source` field naming the standard, section and (where applicable) the
published example.

| Module | Vectors | Sources |
|---|---:|---|
| `numtheory` | 8 | textbook `egcd`/`modinv`/`modexp`/CRT examples, Carmichael numbers, strong pseudoprimes, Mersenne primes |
| `gf256` | 3 | FIPS 197 worked examples and inverse anchors |
| `aes` | 4 | FIPS 197 Appendix B, Appendix C.1, Appendix A.1 key expansion, Figure 7 S-box |
| `modes` | 3 | NIST SP 800-38A F.2 (CBC) and F.5 (CTR), RFC 5652 PKCS#7 |
| `sha256` | 5 | FIPS 180-4 examples, including the 1,000,000 × `a` message |
| `mac` | 6 | RFC 4231 test cases 1, 2, 3, 4, 6, 7 |
| `rsa` | 2 | textbook key `p=61, q=53, e=17, d=2753`; EMSA-PKCS1-v1_5 DigestInfo |

No vector was edited to make a test pass. The RSA suite has no fixed
SHA-256 PKCS#1 vector (RFC 8017 publishes none), so it uses the deterministic
cross-check described below.

## What each test level verifies

The course specifies four mandatory levels per module; every module has all
four.

**V1 — official vectors.** Published examples from FIPS 197, SP 800-38A,
RFC 5652, FIPS 180-4, RFC 4231 and RFC 8017, plus the classic number-theory
cases. The expected values live in `tests/vectors.py` with a source comment.
The AES S-box table is embedded in the test only, never in the library; the
library computes it from the GF(2^8) inverse and the affine map.

**V2 — randomized cross-checks against reference implementations.** Each
module runs at least 1000 random inputs (the file tool runs 200 files of
0–5000 bytes for runtime reasons) against an independent implementation:

| Module | Reference |
|---|---|
| number theory | Python's built-in `pow` / `math.gcd`, pycryptodome primality |
| GF(2^8) | exhaustive polynomial multiplication and brute-force inverses |
| AES | pycryptodome ECB |
| CBC | pycryptodome AES-CBC |
| CTR | `cryptography` AES-CTR |
| SHA-256 | `hashlib` |
| HMAC | stdlib `hmac` |
| RSA | pycryptodome `pkcs1_15`, both directions, 1000 messages |
| file tool | `hashlib`, stdlib `hmac`, pycryptodome signatures both directions, 200 files |

Reference libraries appear only under `tests/`; the package imports none of
them, and the AST checker enforces that.

**V3 — round trips.** `decrypt(encrypt(x)) == x` (block, CBC, CTR, raw RSA,
container), sign/verify round trips, and incremental-vs-one-shot equivalence
for SHA-256 and HMAC. The file tool covers 0, 1, 15, 16, 17, 64 KiB,
64 KiB + 1 and 1 MiB.

**V4 — edge cases and abuse.** Empty input, block boundaries (15/16/17,
55/56/63/64/65 bytes for SHA-256), invalid padding (empty input, wrong
length, pad byte 0, pad byte > 16, inconsistent pad bytes — all `ValueError`),
tampered ciphertext, wrong key/IV/nonce lengths, `gf_inv(0) == 0`, the 256-way
inverse law, S-box permutation property, out-of-range RSA messages,
non-invertible `modinv`, tampered signatures, wrong message/key, `s >= n`,
non-canonical EM, 496/488-bit modulus boundary, corrupted key files, POSIX
modes, CLI exit codes and interactive mode.

## Mutation testing

Mutation testing was done per phase: a deliberate defect is injected, the
relevant tests are run, the defect must be caught, and the file is restored
with `git checkout` and an empty `git diff`/`git status` check. `__pycache__`
is deleted before every run.

### RSA (C5)

Run against `tests/test_rsa.py` (81 tests at that time):

| Mutation | Result |
|---|---|
| swapped `m1`/`m2` in Garner recombination | 12 tests failed |
| padding length `k - tLen - 3` → `k - tLen - 2` | 8 tests failed |
| corrupted DigestInfo OID byte | 4 tests failed |
| `dp = d % p` instead of `d mod (p-1)` | 20 tests failed |
| removed the `p == q` rejection | 100-attempt keygen test failed |

### RSA hardening pre-step

Run against `tests/test_rsa.py` after the approved `secrets.compare_digest`
change:

| Mutation | Result |
|---|---|
| `compare_digest` → `==` | compare_digest spy test failed |
| drop the comparison (`return True`) | 12 tests failed |
| modulus invariant `raise` → `continue` | bit-length test failed |
| removed the signature-length gate | pre-hash spy test failed |
| moved the length gate after hashing | pre-hash spy test failed |
| removed the `s >= n` gate | pre-hash spy test failed |
| removed the `k < 62` gate from `verify` | small-modulus spy test failed |

### File tool (C6)

Run against `tests/test_filetool.py` (`-m "not slow"` for runtime):

| Mutation | Result |
|---|---|
| skipped tag verification | 7 tests failed (wrong MAC, tag flips, tag-order spy) |
| constant IV | container-layout and IV-uniqueness tests failed |
| verified the tag after CBC decryption | tag-order spy test failed |
| allowed AES key == MAC key (and prefix reuse) | both key-separation tests failed |
| off-by-one in the tag slice | 10 tests failed, including all round trips |
| signed the file name instead of the digest | V2 cross-check, `all`, modified-file and CLI tests failed |

Final state after the last restore: 594/594 full suite, 132/132 rules,
`git status --porcelain` empty.

## Slow tests

Three tests are marked `@pytest.mark.slow` and run in CI; deselect them with
`-m "not slow"` for a faster local loop.

| Test | Why it is slow |
|---|---|
| `test_v3_one_megabyte_roundtrip` | pure-Python AES-CBC; 1 MiB encrypt + decrypt takes about 51 s |
| `test_rsa::test_v2_2048_bit_key_matches_reference` | generates a 2048-bit key and cross-checks it with pycryptodome |
| `test_filetool::test_cli_interactive_no_keys_answer_y_generates` | runs the interactive path, which generates a 2048-bit key pair |

## CI validation

- Workflow: `.github/workflows/ci.yml`
- Matrix: Python **3.10**, **3.11**, **3.12**
- Steps: install the package with dev extras, run `pytest -q` (slow tests
  included), then run the AST rule checker explicitly
- Last recorded green run: **https://github.com/ahmedelhagryy/cse242crypto/actions/runs/48326190636**
  - commit `d409df00c7c8b814f1530e168d95dcc1ea9354be` (`phase-6`)
  - conclusion: success on all three Python versions
  - Node.js 20 deprecation notice from `actions/checkout`/`setup-python`; this
    is a runner-side warning, not a failure

P7 changes documentation and adds `bench/bench.py`; it does not touch the
package or the tests, so the counts above remain the authoritative result for
the implementation.

## Phase tags

| Tag | Commit | Delivered |
|---|---|---|
| `phase-0` | `27d9f3f` | repository, tooling and AST enforcement |
| `phase-1` | `9d67ded` | number theory (C1) |
| `phase-2` | `eb5f38f` | AES-128 and GF(2^8) (C2) |
| `phase-3` | `cb857bc` | CBC, CTR and PKCS#7 (C3) |
| `phase-4` | `a6baf93` | SHA-256 and HMAC-SHA256 (C4) |
| `phase-5` | `c310658` | RSA (C5) |
| `phase-6` | `8731428` | file tool (C6) |

Tags record chronological delivery; the plan's C4 was delivered after C3, so
`phase-4` is SHA-256/HMAC. See `docs/DECISIONS.md`.

## Known limitations and open risks

1. **Pure-Python performance.** AES-CBC runs at about 0.08 MiB/s encrypt and
   0.03 MiB/s decrypt; SHA-256 and HMAC-SHA256 at about 0.35 MiB/s. This is a
   teaching implementation, not a performance one. See `docs/REPORT.md` for
   the measured table.
2. **CBC memory use.** Encryption and decryption load the whole file (peak
   roughly 3× file size). Hash, HMAC, signing and tag verification stream in
   64 KiB chunks.
3. **Raw RSA and PKCS#1 v1.5.** The raw API is textbook RSA (deterministic,
   unpadded) and PKCS#1 v1.5 signatures are legacy: they are acceptable for
   this course, not for new production systems. There is no CRT fault check.
4. **File metadata and length.** The container protects contents and
   integrity, not the file name, size or timestamps, and it does not hide the
   plaintext length.
5. **Container CBC key reuse.** Encryption and MAC keys must be separate; the
   tool refuses equal keys and prefix reuse, but it cannot detect a user who
   deliberately reuses a key through a different path.
6. **Atomic writes are best-effort.** There is no file locking and no
   symlink-race hardening; the existence check is not atomic with the rename.
7. **Padding-oracle surface.** `modes.cbc_decrypt` alone does not defend
   against a padding oracle. The file tool makes the risk unreachable by
   verifying the HMAC before decrypting; the raw API still documents the
   caveat.
8. **Entropy.** Keys come from `secrets`; correctness depends on the
   operating system CSPRNG, which the project does not audit.
9. **No keystore or password KDF.** Keys are separate files with mode `0600`;
   the tool has no passphrase protection.
10. **Not audited.** This library has not been independently reviewed and
    must not be used to protect real secrets.
