# cse242crypto — Final Project Report

| Field | Value |
|---|---|
| Course | CSE242 Cryptography — Fall 2026 |
| Project | A from-scratch cryptography library and file-protection tool in Python |
| Repository | <https://github.com/ahmedelhagryy/cse242crypto> |
| Submitted tree | commit `c7dbb4e` (tag `v1.0`), plus the documentation commits that follow it on the submission branch |
| Date | 11 December 2026 |

## Team

| Name | ID | Modules written / can explain |
|---|---|---|
| Ahmed Ali Saleh Elhagry | 23102246 | TO BE FILLED BY THE TEAM |
| Mohamed Alaa Fathy | 23100830 | TO BE FILLED BY THE TEAM |
| Ahmed Abdelsalam Soliman | 23100757 | TO BE FILLED BY THE TEAM |
| Youssef Barakat Moustafa | 23101613 | TO BE FILLED BY THE TEAM |
| Mahmoud Hossam Fath | 23101597 | TO BE FILLED BY THE TEAM |

The last column is deliberately left blank: the repository has a single git
author, so version-control history cannot prove who wrote which module. The
team must fill it truthfully before submission.

## Abstract

This report describes `cse242crypto`, a pure-Python implementation of AES-128,
CBC and CTR modes with PKCS#7 padding, SHA-256, HMAC-SHA256, and RSA with
CRT decryption and RSASSA-PKCS1-v1_5 signatures, built only from the published
standards and the Python standard library. No cryptographic library is imported
by the package; an AST checker enforces that rule, including the ban on `pow`,
`math`, `random` and a copied AES S-box. Correctness is established at four
levels: official vectors (V1), at least 1000 randomized cross-checks against
reference libraries per module (V2), round trips over lengths 0–1000 bytes
(V3), and edge cases (V4). The final suite runs **613 tests, all passing**, and
covers 31 official vectors from eight standards documents. On top of the
primitives, a command-line file tool encrypts with AES-CBC, authenticates with
an encrypt-then-MAC container, hashes and signs files, and verifies before it
decrypts. Measured pure-Python throughput is about 0.38 MiB/s for SHA-256 and
about 0.086 MiB/s for AES-CBC encryption, which is expected for interpreted code
and is reported honestly rather than optimised away.

## 1. Introduction

### 1.1 Problem statement

Calling `cryptography` or `pycryptodome` is easy; re-deriving what those
libraries do from FIPS 197, SP 800-38A, FIPS 180-4, RFC 2104 and RFC 8017 is
not. A single wrong nibble in an S-box, a byte-order mistake in the SHA-256
length field, or an off-by-one in the PKCS#7 padding produces output that looks
plausible and is wrong. The project therefore has three goals: implement each
primitive exactly as specified; prove correctness against published vectors and
independent implementations without letting those implementations leak into the
package; and compose the primitives into a file tool whose composition adds no
new weakness.

### 1.2 Objectives

- Implement the five core requirements (C1–C5) and the final file-tool
  requirement with the exact public API fixed by the course specification.
- Enforce the "from scratch" rules mechanically (AST analysis in CI), not by
  review alone.
- Test every module at the four required levels V1–V4.
- Show that the tests can fail by mutation testing.
- Deliver a file tool that authenticates before decrypting and never reuses a
  key.
- Report design, evidence, performance and limitations honestly.

## 2. Background

AES-128 (FIPS 197) is a 10-round substitution-permutation network over a
column-major 4×4 state. Its S-box is the multiplicative inverse in GF(2^8)
modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`) followed by an affine map; the course
forbids copying the 256-byte table. SP 800-38A defines CBC, where
`C_i = E(P_i xor C_{i-1})`, and CTR, where a counter block is encrypted and
XORed with the data. PKCS#7 (RFC 5652) pads to a multiple of the block size,
always adding a full block when the input already fits. SHA-256 (FIPS 180-4) is
a Merkle–Damgård hash: 64-byte blocks, 64 compression rounds on eight 32-bit
words, and a 64-bit big-endian length field. HMAC (RFC 2104) is
`H(opad || H(ipad || message))`. RSA (RFC 8017) uses `n = p*q`, `e*d = 1 mod
lcm(p-1, q-1)`, CRT recombination for private operations, and
EMSA-PKCS1-v1_5 encoding for signatures.

## 3. Design

### 3.1 Architecture

The package is built bottom-up; each module depends only on modules below it.

| Module | Responsibility |
|---|---|
| `numtheory.py` | iterative `egcd`, `modinv`, square-and-multiply `modexp`, Miller–Rabin, `gen_prime`, CRT |
| `gf256.py` | multiplication and inversion in GF(2^8) modulo `0x11B` |
| `aes.py` | key expansion, block encryption/decryption, S-box computed from the inverse and affine map |
| `modes.py` | PKCS#7 padding, CBC, CTR |
| `sha256.py` | incremental `SHA256` class and one-shot `sha256()` |
| `mac.py` | incremental `HMAC` class and one-shot `hmac_sha256()` |
| `rsa.py` | key generation, raw RSA, CRT decryption/signing, PKCS#1 v1.5 |
| `filetool.py` | CSE2 container, key files, streaming hash/HMAC/sign, atomic writes, CLI |
| `__main__.py` | `python -m cse242crypto` entry point and exit codes |

The package imports only `secrets`, `argparse`, `os`, `sys`, `typing`,
`collections.abc` and its own modules. `struct` is permitted by the rules but is
not needed: hashing, HMAC and RSA use `int.from_bytes`, `int.to_bytes` and
`bytes` operations instead. (`tests/test_rules.py` parses every package file and
rejects forbidden imports, `pow`, `math`, `random` and any literal 256-entry
table.) `filetool.py` implements no cryptography of its own; it composes
`modes`, `mac`, `sha256` and `rsa`.

### 3.2 Key representation

A public key is the named tuple `PublicKey(n, e)` and a private key is
`PrivateKey(n, d, p, q, dp, dq, qinv)`. Both are tuples, so plain unpacking also
works, and every function accepts any iterable of the right length. Generation
draws two primes with the top two bits set, rejects `p == q` and any
`gcd(e, p-1) != 1` or `gcd(e, q-1) != 1`, and regenerates until `n` has exactly
the requested bit length. `d` is computed through the project's own `egcd`
(`d = e^-1 mod lcm(p-1, q-1)`), then `dp`, `dq` and `qinv = q^-1 mod p`. There
is no CRT fault check, because the agreed private representation does not store
`e`; the file tool compensates by verifying each signature it produces against
the public key.

### 3.3 File-tool container

```text
offset 0      "CSE2"                     magic, 4 bytes
offset 4      0x01                       version, 1 byte
offset 5      IV                         random, 16 bytes
offset 21     ciphertext                 AES-128-CBC + PKCS#7, n*16 bytes, n >= 1
offset 21+ct  tag                        HMAC-SHA256, 32 bytes
```

The tag is `HMAC-SHA256(mac_key, "CSE2" || version || IV || ciphertext)`, so the
header is authenticated as well as the payload. The minimum container is
69 bytes. A fresh IV is drawn with `secrets.token_bytes(16)` for every
encryption.

## 4. Implementation

### 4.1 Number theory (C1)

`egcd` is iterative, so it cannot hit the recursion limit, and it handles zero
and negative inputs. `modexp` is square-and-multiply over integers only.
`is_probable_prime` divides by small primes first and then runs Miller–Rabin
with bases from `secrets` (default 40 rounds); Carmichael numbers and strong
pseudoprimes are rejected by tests. `gen_prime` sets the top two bits of a
random candidate, forces it odd, and retries until it passes Miller–Rabin.
`crt` validates pairwise coprimality and returns the unique residue in
`[0, product)`.

### 4.2 GF(2^8) and AES-128 (C2)

`gf_mul` is shift-and-add with reduction by `0x11B`; `gf_inv(a)` is `a^254`,
with `gf_inv(0) = 0` by the AES convention. The S-box is computed once at import
from `gf_inv` and the affine map
`b = s ^ rotl8(s,1) ^ rotl8(s,2) ^ rotl8(s,3) ^ rotl8(s,4) ^ 0x63`; the inverse
S-box is derived by inverting that table. Round constants are generated by
repeated doubling in GF(2^8), not typed in. The cipher runs 10 rounds
(`SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey`) with a final round
without `MixColumns`; decryption applies the inverse operations in reverse
order.

### 4.3 CBC, PKCS#7 and CTR (C3)

`cbc_encrypt` pads and chains `C_i = E(P_i xor C_{i-1})` with `C_0 = IV`.
`cbc_decrypt` requires a non-empty multiple of 16 bytes and then unpads.
`pkcs7_unpad` is strict: the data must be non-empty, a multiple of the block
size, the pad byte must be in `1..block`, and every pad byte must equal it;
any violation raises `ValueError`.

**CTR and SP 800-38A.** The required public API is
`ctr_crypt(key, nonce8, data)`: an 8-byte nonce followed by a 64-bit big-endian
counter starting at 0, with the same function used for encryption and
decryption and `ValueError` on counter overflow. The SP 800-38A F.5 vector,
however, starts from a full 16-byte initial counter block
(`f0f1…feff`), which an 8-byte nonce cannot express. An internal helper
`_ctr_xcrypt(key, counter_block16, data)` therefore implements CTR with a
full 128-bit big-endian increment, and it is used both by `ctr_crypt` (after
building `nonce8 || 0^64`) and by the V1 test that reproduces the official
vector. The public signature is unchanged.

### 4.4 SHA-256 and HMAC-SHA256 (C4)

Messages are processed in 64-byte blocks with big-endian words. The padding is
`0x80`, zeros, then the 64-bit big-endian bit length. The compression function
runs 64 rounds over eight 32-bit words with the constants published in FIPS
180-4 Sections 4.2.2 and 5.3.3. `SHA256` supports incremental `update` and a
repeatable `digest`. HMAC hashes keys longer than 64 bytes, zero-pads shorter
ones, and uses `ipad = 0x36`, `opad = 0x5c`. The incremental `HMAC` class is what
lets the file tool authenticate large files in 64 KiB chunks.

### 4.5 RSA (C5)

Raw RSA implements RSAEP and RSADP: `encrypt(m, public)` computes `m^e mod n`
and `decrypt(c, private)` computes `c^d mod n`, both requiring `m, c` in
`[0, n)`. Decryption and signing use Garner's CRT recombination
(`m1 = c^dp mod p`, `m2 = c^dq mod q`, `h = qinv*(m1-m2) mod p`, `m = m2 + h*q`),
which is roughly two to four times faster than one full-size exponentiation.
Signatures follow RFC 8017 Sections 8.2 and 9.2:

```text
EM = 0x00 || 0x01 || 0xFF ... 0xFF || 0x00 || DigestInfo || SHA-256(M)
```

with the 19-byte SHA-256 `DigestInfo` prefix
`3031300d060960864801650304020105000420`. Signatures are exactly `k` bytes with
leading zeros preserved. Verification does not parse the recovered encoding: it
rebuilds the canonical `EM` and compares all `k` bytes with
`secrets.compare_digest`, which rejects non-canonical encodings. Malformed
caller input raises; a bad signature returns `False`.

## 5. Testing methodology

Every module is verified with the four methods required by the course.

- **V1 — official vectors.** 31 vectors from FIPS 197 (Appendix A.1, B, C.1),
  SP 800-38A (F.2 CBC, F.5 CTR), FIPS 180-4 (empty string, `abc`, 56-byte
  message, 1,000,000 × `a`), RFC 4231 (cases 1, 2, 3, 4, 6, 7), RFC 5652
  (PKCS#7 examples), RFC 8017/known-answer values for RSA and NIST CAVP
  values for number theory. Each vector is stored in `tests/vectors.py` with
  its source; none was edited to make a test pass.
- **V2 — random cross-checks.** At least 1000 random inputs per module against
  `hashlib`, `hmac`, pycryptodome or `cryptography` (and built-in `pow` /
  `math.gcd` as number-theory references, in tests only). For RSA, our
  signature is verified by pycryptodome, pycryptodome's signature is verified
  by us, and the two byte strings are compared for equality.
- **V3 — round trips.** `decrypt(encrypt(x)) == x` for random lengths 0–1000
  bytes (CBC, CTR, RSA raw, sign/verify, file tool). AES is a block cipher, so
  its round trip uses 16-byte blocks; SHA-256 has no decryption, so its round
  trip compares incremental and one-shot hashing.
- **V4 — edge cases.** Empty input, exactly one block, SHA-256 inputs of 55, 56
  and 64 bytes, invalid PKCS#7 padding (empty, wrong length, pad byte 0, pad
  byte > block, inconsistent pad bytes — all raise `ValueError`), tampered
  signatures, wrong keys, wrong lengths and out-of-range RSA integers.

### 5.1 Mutation testing

Tests can exist without being able to fail. To show they can, known defects
were injected in throwaway copies and the suite had to catch each one. Thirteen
mutants are recorded in the tables in `docs/DECISIONS.md`: seven in RSA
signature verification (comparison removed, invariant disabled, four pre-hash
gates removed) and six in the file tool (tag check skipped, constant IV, tag
verified after decryption, key reuse allowed, off-by-one tag slice, file name
signed instead of the digest). All thirteen were caught. The primitive-level
batch — round constant, ShiftRows direction, GF reduction polynomial, GF
inverse exponent, CBC chaining, SHA-256 message schedule and padding target,
HMAC `ipad` — is recorded in the project log, and no mutant in that batch
survived either.

### 5.2 Continuous integration

GitHub Actions runs the suite on Python 3.10, 3.11 and 3.12 for every push to
`main`, installs the development extras, runs `pytest -q` with the slow tests
included, and then runs the AST rule checker explicitly. The run for the
submitted commit is GitHub Actions run `48647754200` on `c7dbb4e`, green on all
three versions. Tags `phase-0` through `phase-7` and `v1.0` were created only
after a green run.

## 6. Results

The suite contains **613 tests in nine files, all passing**, in about two
minutes on the development machine. `tests/test_rules.py` contributes 132 of
those tests and completes in under a second. `docs/TEST_RESULTS.md` is generated
by `scripts/gen_test_results.py` from a real JUnit-XML run and lists every test
with its outcome, the 31 vectors with their sources, and a CI placeholder that
is never filled in by hand.

Three tests are marked slow: the 1 MiB container round trip (about 51 s of pure
Python AES), the 2048-bit RSA cross-check, and the interactive path that
generates a 2048-bit key. All 23 functions in the required API match the
specification's names, parameter order, defaults and return types.

## 7. Performance

The benchmark is reproducible with `python bench/bench.py` (`--csv PATH` writes
the same numbers, `--charts DIR` writes the PNG charts). Method:
`time.perf_counter` around complete public-API calls, one untimed 1 KiB warm-up
per operation, three repetitions per data size, three per RSA key generation,
20 per signature operation and five per modular exponentiation. Throughput is
plaintext MiB/s. The same script times the reference libraries (`hashlib`, the
standard-library `hmac`, pycryptodome AES and RSA, built-in `pow`) on the same
data, so the comparison below is measured, not asserted. The raw rows are in
`docs/benchmark.csv`.

Environment: CPython 3.14.10, Linux 7.2.15 (x86-64), Intel Core i5-10300H at
2.50 GHz, 8 logical CPUs. One full run took 96.3 s.

**Table 1 — 256 KiB of data (mean of 3 runs).**

| Operation | Ours (MiB/s) | Reference (MiB/s) | Ratio |
|---|---:|---:|---:|
| SHA-256 | 0.379 | 505.100 (`hashlib`) | ≈1330× |
| HMAC-SHA256 | 0.380 | 533.311 (stdlib `hmac`) | ≈1400× |
| AES-128-CBC encrypt | 0.086 | 726.004 (pycryptodome) | ≈8400× |
| AES-128-CBC decrypt | 0.039 | 514.902 (pycryptodome) | ≈13200× |

**Table 2 — RSA-2048 (mean; 3 key generations, 20 sign/verify runs).**

| Operation | Ours | pycryptodome | Ratio |
|---|---:|---:|---:|
| Key generation | 0.619 s | 0.467 s | ≈1.3× |
| Sign (1152-byte message) | 11.04 ms | 1.09 ms | ≈10× |
| Verify (1152-byte message) | 3.01 ms | 0.087 ms | ≈35× |

**Table 3 — modular exponentiation (2048-bit base and exponent, 5 runs).**

| Operation | Ours `modexp` | Built-in `pow` | Ratio |
|---|---:|---:|---:|
| `base^exp mod m` | 16.70 ms | 16.56 ms | ≈1.01× |

**Table 4 — file tool (256 KiB, mean of 3 runs).**

| Operation | Throughput (MiB/s) |
|---|---:|
| Encrypt | 0.071 |
| Decrypt | 0.035 |

![Throughput at 256 KiB, ours versus the reference libraries](benchmark_throughput.png)

![RSA-2048 and modular exponentiation wall time, ours versus the reference libraries](benchmark_rsa.png)

Observations. Decryption is about twice as slow as encryption because
`InvMixColumns` and the inverse S-box cost more than the forward operations in
pure Python. SHA-256 and HMAC both reach about 0.38 MiB/s. RSA key generation is
only 1.3× slower than pycryptodome's C generator, because prime search is
dominated by the number of Miller–Rabin rounds rather than by arithmetic
throughput; signing is about 10× and verification about 35× slower, and
modular exponentiation is within 1 % of the built-in `pow`, because both spend
their time in the same C big-integer multiplications and the Python loop adds
little at 2048 bits. The file tool is slightly slower than direct CBC because
it also computes the HMAC, draws the IV and performs atomic writes with `fsync`.
A 1 MiB row is omitted deliberately: one CBC encryption of 1 MiB takes about
13 s and one decryption about 28 s, so the full matrix would take many minutes;
the 1 MiB round trip is covered by a slow test. The large factors in Table 1 are
the expected cost of executing every round in Python instead of C with hardware
acceleration; no algorithm was specialised to improve the numbers.

## 8. Security discussion

**Composition.** The file tool is encrypt-then-MAC with independent keys and a
tag that covers the header and ciphertext. The tag is verified with
`secrets.compare_digest` before any decryption, so a forged or corrupted
container produces a clean error and no output file. This makes the CBC
padding-oracle risk unreachable in the tool even though the raw `modes` API has
no oracle protection of its own. A spy test asserts that `cbc_decrypt` is never
called when the tag is wrong.

**HMAC design note.** The tool exposes two different, deliberately separate MAC
uses. First, `hmac FILE --mackey M` and `all FILE` print the HMAC-SHA256 of the
plaintext file, because the course requirement asks the tool to "compute the
HMAC of the file" and a plaintext digest is the natural reading of that
sentence. Second, `encrypt` stores an encrypt-then-MAC tag over
`header || ciphertext` inside the container. The second tag is what protects
confidentiality and integrity: authenticating the ciphertext before decryption
is what removes the padding oracle, and authenticating the header prevents an
attacker from flipping the version byte or the IV. Both MACs use the same
dedicated 32-byte MAC key, which is never the AES key; the tool refuses equal
keys and refuses a MAC key that starts with the AES key.

**H1 — one snapshot, authenticate then decrypt.** `decrypt_file` opens the
container once, checks with `fstat` that the descriptor is a regular file,
reads the announced size, and buffers exactly one in-memory snapshot. The HMAC
and the later CBC decryption both operate on that same immutable byte string,
so the bytes that were authenticated are the bytes that are decrypted. A
check-then-open design would leave a window in which the file could be replaced
between the size check, the MAC and the decryption.

**H2 — output permissions and durable rename.** Decrypted plaintext is written
with mode `0600` through `os.open(..., O_CREAT | O_EXCL | O_WRONLY, 0o600)`, so
it is never world-readable even under a permissive umask. Outputs are written to
a uniquely named temporary file in the destination directory, flushed and
`fsync`-ed, renamed with `os.replace`, and then the parent directory is
`fsync`-ed on a best-effort basis. The directory fsync is deliberately outside
the write error handler: a failure there affects only post-crash durability of
the rename, not the correctness of the write, so it must not turn a successful
decryption into an error.

**Key separation and entropy.** All keys, IVs and Miller–Rabin bases come from
`secrets`, i.e. the operating system CSPRNG. The project does not audit the OS
source. Container commands require a 16-byte AES key and a 32-byte MAC key; the
`hmac` utility accepts any non-empty key because RFC 4231 itself uses 20-byte
keys.

**RSA caveats.** Raw RSA is textbook RSA: deterministic, unpadded and
multiplicative, so it must not be used for confidentiality. PKCS#1 v1.5
signatures are deterministic and legacy; RSA-PSS would be the modern choice.
There is no CRT fault check. The minimum accepted modulus is 512 bits for
testing; production keys must be 2048 bits or more.

**Metadata and file handling.** The container does not hide the file name or the
plaintext length (the ciphertext length reveals the padded plaintext length).
There is no file locking and no symlink-race hardening; the existence check is
best-effort.

**Audit status.** None of this has been independently reviewed. It is course
work, not a product.

## 9. Limitations

1. **Performance.** Pure-Python AES runs at about 0.09 MiB/s encrypting and
   0.04 MiB/s decrypting; SHA-256 and HMAC at about 0.38 MiB/s.
2. **Memory.** CBC loads the whole file, with peak memory around three times the
   file size. Hashing, HMAC, signing and tag verification stream in 64 KiB
   chunks.
3. **No streaming CBC.** A chunked CBC implementation would bound memory but is
   out of scope.
4. **Container scope.** Contents and integrity only: no file-name or metadata
   protection, no length hiding, no compression.
5. **Key storage.** Keys are plain files, not a keystore; there is no
   passphrase-based key derivation.
6. **RSA caveats.** PKCS#1 v1.5 signatures, no CRT fault check, 512-bit minimum
   for tests, and raw RSA unsuitable for encryption.
7. **Best-effort atomicity.** No locking, no symlink-race defence, and the
   overwrite check is not atomic with the rename.
8. **Platform coverage.** CI covers CPython 3.10–3.12 on Linux; benchmarks were
   measured on CPython 3.14.10 on one machine, so absolute timings differ
   elsewhere.
9. **Not audited.** The library must not be used to protect real secrets.

## 10. Use of AI tools

The course permits AI assistants if their use is listed and every line can be
explained. The full phase-by-phase log is in `docs/AI_USAGE.md`; this section
summarises it.

**What AI was used for.** An AI assistant (DeepSeek V4.1 Flash via OpenCode) was
used to: draft the phase plan, packaging files and CI workflow; draft the AST
rule checker and its synthetic-snippet tests; draft the V1–V4 test suites,
including the 1000-input random cross-checks and the official vectors with their
sources; draft first versions of every algorithm module and the file tool; draft
the documentation (decisions, explainers, test-results generator, this report);
and run the mutation audits in throwaway copies.

**What AI was not used for.** No official vector was invented, altered or
hard-coded to make a test pass. No reference-library code was copied into
`cse242crypto/`. No key material was read, printed or committed. All git writes
(push, tag, merge) were left to the team.

**Review and explainability.** Every change was reviewed as a diff before it was
committed, and the team is responsible for every line: the code is treated as a
draft that the team must be able to derive and modify in the oral exam. The
`docs/EXPLAIN_*.md` walkthroughs exist for exactly that purpose.

**Process problems, honestly.** The log records five issues. (1) During
hardening, the assistant edited `cse242crypto/filetool.py` before the team had
approved the implementation; it was recorded as such and put under review
rather than hidden. (2) A first test run failed for the wrong reason — a test
helper did not exist — and was fixed in the test setup without touching the
library or existing tests. (3) A mutation that removed a redundant `fchmod`
call survived; instead of deleting the test, the behaviour was investigated and
the call was removed by team decision after showing that `os.open(...,
0o600)` already yields `0600`. (4) A suspected message bug came from a
non-verbatim paste and was closed after checking the source. (5) One mutation
audit was interrupted and later re-run from fresh copies, so only the complete
run is cited as evidence. These are recorded rather than smoothed over.

## 11. Conclusion

The project delivers all five core requirements and the final file tool from
scratch. AES-128, CBC, CTR, PKCS#7, SHA-256, HMAC-SHA256 and RSA all match the
official vectors and independent reference implementations, with 613 tests
passing on CPython 3.14.10 locally and on 3.10, 3.11 and 3.12 in CI, and with
every injected defect in the mutation audits caught by the suite. The S-box is computed rather than
copied, the banned helpers are absent and mechanically enforced, and the file
tool composes the primitives defensibly: encrypt-then-MAC, separate keys,
authentication before decryption, one snapshot for verification and decryption,
and `0600` plaintext output. Performance is what pure Python predicts — one to
three orders of magnitude below C implementations — and is reported as measured.
The remaining weaknesses are the documented ones: whole-file CBC, no CRT fault
check, a legacy signature padding scheme, no metadata protection, and a
deliberately small test modulus. Within those limits, the implementation is
correct, explainable and honest about what it does not do.

## 12. Future work

- Stream CBC (or use CTR) so container operations have bounded memory.
- Add RSA-PSS and OAEP, and a CRT fault check by storing `e` in the private key.
- Add AES-GCM as an authenticated-encryption alternative.
- Add password-based key derivation for encrypted key files.
- Extend CI to macOS and Windows and add coverage reporting.

## References

1. NIST, **FIPS 197** — *Advanced Encryption Standard (AES)*, 2001.
2. NIST, **SP 800-38A** — *Recommendation for Block Cipher Modes of Operation*,
   2001.
3. NIST, **FIPS 180-4** — *Secure Hash Standard (SHS)*, 2015.
4. H. Krawczyk, M. Bellare, R. Canetti, **RFC 2104** — *HMAC: Keyed-Hashing for
   Message Authentication*, 1997.
5. M. Nystrom, **RFC 4231** — *Identifiers and Test Vectors for HMAC-SHA-2*,
   2005.
6. K. Moriarty (ed.), **RFC 8017** — *PKCS #1: RSA Cryptography Specifications
   Version 2.2*, 2016.
7. R. Housley, **RFC 5652** — *Cryptographic Message Syntax (CMS)*, 2009
   (PKCS#7 padding examples).
8. NIST, **FIPS 186-4** — *Digital Signature Standard (DSS)*, 2013
   (probabilistic primality testing).
9. D. Eastlake 3rd, T. Hansen, **RFC 4086** — *Randomness Requirements for
   Security*, 2005.
10. Project repository: `docs/DECISIONS.md`, `docs/TEST_RESULTS.md`,
    `docs/AI_USAGE.md`, `docs/EXPLAIN_*.md`.
