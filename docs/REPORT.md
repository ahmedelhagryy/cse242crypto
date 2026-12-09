# cse242crypto — Final Project Report

**Course:** CSE242 Cryptography
**Project:** A from-scratch cryptography library and file-protection tool
**Repository:** https://github.com/ahmedelhagryy/cse242crypto
**Final code commit:** `d409df0` (tag `phase-6`)
**Documentation phase:** P7 (2026-12-09)

---

## 1. Project overview

`cse242crypto` is a pure-Python implementation of the cryptographic building
blocks taught in CSE242, written without any cryptographic library inside the
package. It implements number theory, GF(2^8) arithmetic, AES-128, CBC and
CTR modes, PKCS#7 padding, SHA-256, HMAC-SHA256, RSA key generation, raw RSA,
CRT decryption and PKCS#1 v1.5 signatures. On top of these primitives it
provides a command-line file-protection tool that encrypts and authenticates
files with an encrypt-then-MAC container, hashes them, and signs them.

The package imports only the Python standard library modules permitted by the
project rules (`secrets`, `os`, `struct`, `argparse`, `sys`) and its own
modules. Every forbidden import, the built-in `pow`, `math`, `random`, and any
literal 256-entry table are rejected by an AST checker that runs in the test
suite and in CI. Reference libraries (pycryptodome, `cryptography`, `hashlib`,
`hmac`) appear only under `tests/`, where they are used as independent
cross-checks.

This is an educational implementation. It has not been independently audited
and it is not production-grade cryptography; Section 16 and Section 17 explain
why in detail.

## 2. Problem statement

Building cryptography from a specification is different from calling an
existing library. A correct-looking implementation can be wrong in ways that
tests only reveal if they use official vectors, independent implementations,
round trips and adversarial inputs. The project therefore has to solve three
problems at once:

1. implement each primitive exactly as specified, including byte order, state
   layout, padding and key-schedule details;
2. prove that the implementation is correct against published vectors and
   reference implementations, without letting the reference implementation
   leak into the package;
3. combine the primitives into a file tool whose composition does not
   introduce new weaknesses — most importantly, authenticate before
   decrypting, and never reuse one key for two purposes.

## 3. Objectives

- Implement the six required components (C1–C6) with the exact public API
  fixed by the course specification.
- Enforce the "from scratch" rules mechanically, not by review alone.
- Test every module at four levels: official vectors (V1), randomized
  cross-checks against reference implementations (V2), round trips (V3), and
  edge cases and abuse (V4).
- Demonstrate that the tests are meaningful by mutation testing: inject known
  defects and confirm the suite catches each one.
- Deliver a file tool that is secure in its composition (encrypt-then-MAC,
  separate keys, tag checked before decryption, constant-time comparison).
- Document the design, the decisions, the test evidence and the performance
  honestly, including limitations.

## 4. Architecture and module responsibilities

The package is built bottom-up; each module depends only on the ones below it.

| Module | Responsibility |
|---|---|
| `numtheory.py` | iterative `egcd`, `modinv`, square-and-multiply `modexp`, Miller-Rabin `is_probable_prime`, `gen_prime`, CRT |
| `gf256.py` | multiplication and inversion in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`) |
| `aes.py` | AES-128 key expansion, block encryption and decryption, S-box computed from the field inverse and affine map |
| `modes.py` | PKCS#7 padding, CBC encryption/decryption, CTR keystream |
| `sha256.py` | incremental SHA-256 (`SHA256` class) and one-shot `sha256()` |
| `mac.py` | incremental HMAC-SHA256 (`HMAC` class) and one-shot `hmac_sha256()` |
| `rsa.py` | key generation, raw RSA, CRT decryption/signing, PKCS#1 v1.5 |
| `filetool.py` | CSE2 container, key files, streaming hash/HMAC/sign, atomic writes, CLI handlers, interactive mode |
| `__main__.py` | `python -m cse242crypto` entry point and exit code |

Supporting material: `tests/` (vectors, V1–V4 tests, AST checker),
`bench/bench.py` (reproducible benchmarks), `docs/` (decisions, AI usage,
test results, oral-exam explainers) and this report.

The layering matters for review: `filetool.py` does not reimplement any
cryptography. It calls `modes.cbc_encrypt`/`cbc_decrypt`, `mac.HMAC`,
`sha256.SHA256`, and `rsa.sign_digest`/`verify_digest`, and adds only the
composition, file I/O and error handling.

## 5. Implemented algorithms

**Number theory (C1).** `egcd` is iterative so it cannot hit Python's
recursion limit, and it handles zero and negative inputs. `modexp` is
square-and-multiply with integer arithmetic only. `is_probable_prime` does
trial division by small primes first, then Miller-Rabin with bases drawn from
`secrets` (default 40 rounds). `gen_prime` sets the top two bits of a
`secrets`-drawn candidate so the product of two primes has exactly the
requested bit length. `crt` validates pairwise coprimality and returns the
unique residue in `[0, product)`.

**GF(2^8) (C2).** `gf_mul` is shift-and-add with reduction by `0x11B`;
`gf_inv(a)` is `a^254`, with `gf_inv(0) = 0` by convention.

**AES-128 (C2).** The state is column-major. The S-box is computed at import
time from `gf_inv` and the affine transform
`b = s ^ rotl8(s,1) ^ rotl8(s,2) ^ rotl8(s,3) ^ rotl8(s,4) ^ 0x63`, and the
inverse S-box is derived by inverting the computed table. Round constants are
generated by repeated doubling in GF(2^8). The cipher has 10 rounds with
`SubBytes`, `ShiftRows`, `MixColumns` and `AddRoundKey`, and a final round
without `MixColumns`; decryption applies the inverse operations in reverse
order.

**Modes (C3).** CBC chains `C_i = E(P_i xor C_{i-1})` with `C_0 = IV`.
PKCS#7 always adds padding, including a full block when the input is already a
multiple of the block size. CTR builds `E(nonce8 || counter64)` blocks, with
the counter incrementing big-endian. Because SP 800-38A's CTR vector uses a
full 16-byte initial counter block that the public API cannot express, an
internal `_ctr_xcrypt` helper performs the full 128-bit big-endian increment
and is used both by `ctr_crypt` and by the official vector test.

**SHA-256 (C4).** Messages are processed in 64-byte blocks with big-endian
words. The padding is `0x80`, zeros, then the 64-bit big-endian bit length.
The compression function runs 64 rounds over eight 32-bit words. The round
constants `K` and initial value `H(0)` are the values published in FIPS 180-4
Sections 4.2.2 and 5.3.3. The `SHA256` class supports incremental `update`
and a repeatable `digest`.

**HMAC-SHA256 (C4).** Keys longer than 64 bytes are hashed; shorter keys are
zero-padded to 64. The construction is
`H(opad_key || H(ipad_key || message))` with `ipad = 0x36` and `opad = 0x5c`.
The `HMAC` class is incremental, which is what lets the file tool authenticate
large files in chunks.

**RSA (C5).** See Section 6 and Section 9.

## 6. Key generation and key representation

A public key is the named tuple `PublicKey(n, e)` and a private key is
`PrivateKey(n, d, p, q, dp, dq, qinv)`. Both are tuples, so plain unpacking
also works, and the functions accept any iterable of the right length.

Generation draws two primes of `bits // 2` and `bits - bits // 2` bits
(`gen_prime` sets the top two bits, so each prime is at least `3/4` of its bit
range). It rejects `p == q`, `gcd(e, p-1) != 1`, `gcd(e, q-1) != 1`, and any
`n` whose bit length is not exactly `bits`; after 100 failed attempts it
raises `RuntimeError` rather than looping forever. The private exponent is
`d = e^-1 mod lcm(p-1, q-1)`, computed through the project's `egcd` (no
`math`). The CRT values are `dp = d mod (p-1)`, `dq = d mod (q-1)` and
`qinv = q^-1 mod p`.

The minimum accepted size is 512 bits: EMSA-PKCS1-v1_5 with SHA-256 needs a
modulus of at least 496 bits, and 512 is the smallest conventional test size.
Production use would require 2048 bits or more. Keys generated for tests are
deliberately small (512 bits) to keep the suite fast and are not secure.

There is no CRT fault check. A recomputation with the public exponent would
require storing `e` in the private key, which the agreed representation does
not do. The file tool therefore verifies each signature it produces with the
public key immediately after signing, and this limitation is documented.

## 7. AES-CBC and PKCS#7

`cbc_encrypt(key, iv, plaintext)` pads with PKCS#7 and encrypts
`C_i = E(P_i xor C_{i-1})`. `cbc_decrypt(key, iv, ciphertext)` requires a
non-empty multiple of 16 bytes, decrypts and then removes the padding.
`pkcs7_unpad` is strict: the data must be non-empty, a multiple of the block
size, the pad byte must be in `1..block`, and every pad byte must equal it.
Any violation raises `ValueError`.

The tests verify CBC against the SP 800-38A F.2 vectors through an internal
raw-chaining helper, because the published vectors have no padding, and
separately verify padded CBC against pycryptodome for random lengths. They
also confirm the spec's "always pad" rule: a 16-byte plaintext produces a
32-byte ciphertext.

CBC is only used for confidentiality, never for authentication. Its role in
the container is described in Section 8 and Section 10.

## 8. HMAC-SHA256 and Encrypt-then-MAC

Encrypt-then-MAC means: encrypt the plaintext, then authenticate the
ciphertext and header. The receiver verifies the tag first and only decrypts
if it matches. This ordering avoids the classic MAC-then-encrypt and
encrypt-and-MAC pitfalls, in particular padding-oracle attacks: a corrupted
or forged container is rejected by the tag comparison before CBC ever runs.

The container tag is

```text
tag = HMAC-SHA256(mac_key, "CSE2" || version || IV || ciphertext)
```

so the header is authenticated too. Flipping the version byte or the IV is
detected exactly like flipping a ciphertext byte.

The MAC key is independent of the AES key. The tool refuses an AES key equal
to the MAC key and also refuses a MAC key that starts with the AES key, which
is the shape an accidental copy or concatenation takes. Container commands
require a 16-byte AES key and a 32-byte MAC key. The `hmac` utility command
accepts any non-empty key length because it is a general HMAC tool (the
RFC 4231 vectors use 20-byte keys).

Tag comparison uses `secrets.compare_digest`. The signature comparison in
`rsa.py` uses the same function; there is no hand-written constant-time
helper and no private helper imported between modules.

## 9. RSA and PKCS#1 v1.5 SHA-256 signatures

Raw RSA implements RSAEP and RSADP: `encrypt(m, public)` computes
`m^e mod n`, and `decrypt(c, private)` computes the same with the private
exponent. Both require the input integer to be in `[0, n)`. Decryption and
signing use Garner's CRT recombination,
`m1 = c^dp mod p`, `m2 = c^dq mod q`, `h = qinv*(m1 - m2) mod p`,
`m = m2 + h*q`, which is roughly two to four times faster than one full-size
exponentiation.

Signatures follow RFC 8017 Sections 8.2 and 9.2 (RSASSA-PKCS1-v1_5 with
EMSA-PKCS1-v1_5):

```text
EM = 0x00 || 0x01 || 0xFF ... 0xFF || 0x00 || DigestInfo || SHA-256(M)
```

`DigestInfo` is the 19-byte DER prefix
`3031300d060960864801650304020105000420` followed by the 32-byte digest, so
`tLen = 51` and the modulus must satisfy `k >= tLen + 11 = 62` bytes.
Signatures are exactly `k` bytes with leading zeros preserved.

Verification does not parse the recovered encoding. It rebuilds the entire
canonical `EM` from the message and compares all `k` bytes with
`secrets.compare_digest`. This rejects non-canonical encodings such as an
extra zero byte before the DigestInfo. Malformed caller input (wrong types,
wrong digest length, `s >= n`, `k < 62`) is distinguished from a bad
signature: the former raises, the latter returns `False`. The file tool uses
`sign_digest` and `verify_digest` so it can hash a file incrementally and
sign the resulting 32-byte digest without reading the file again.

## 10. File-tool container format

```text
offset 0      "CSE2"                     magic, 4 bytes
offset 4      0x01                       version, 1 byte
offset 5      IV                         random, 16 bytes
offset 21     ciphertext                 AES-128-CBC + PKCS#7, n*16 bytes, n >= 1
offset 21+ct  tag                        HMAC-SHA256, 32 bytes
```

The minimum size is `21 + 16 + 32 = 69` bytes. A fresh IV is drawn with
`secrets.token_bytes(16)` for every encryption, so encrypting the same file
twice yields different containers. The tag is computed over everything before
it, so both the header and the ciphertext are authenticated.

Decryption checks the minimum size, magic and version, computes the HMAC over
the file in 64 KiB chunks, and compares it with the stored tag using
`secrets.compare_digest`. Only after a match does it read the ciphertext,
call `cbc_decrypt`, and write the output atomically. A wrong tag produces a
clean error and no output file. A test spies on `cbc_decrypt` and confirms it
is never called for a bad tag, which keeps the padding-oracle risk unreachable
in this tool even though the raw `modes` API has no oracle protection of its
own.

Outputs are written to a uniquely named temporary file in the destination
directory, created with the final permissions, flushed, `fsync`-ed, and
renamed with `os.replace`; a failure removes the temporary file. Secret key
files (`aes.key`, `mac.key`, `rsa_private.key`) are created with mode `0600`
via `os.open`, so they never exist with a permissive mode. Input and output
paths must differ, and an existing output is not overwritten without
`--force`.

## 11. CLI commands and usage examples

```bash
python -m cse242crypto keygen --out keys
python -m cse242crypto encrypt report.pdf --keys keys
python -m cse242crypto decrypt report.pdf.enc --keys keys
python -m cse242crypto hash report.pdf
python -m cse242crypto hmac report.pdf --mackey keys/mac.key
python -m cse242crypto sign report.pdf --priv keys/rsa_private.key
python -m cse242crypto verify report.pdf report.pdf.sig --pub keys/rsa_public.key
python -m cse242crypto all report.pdf --keys keys
python -m cse242crypto            # interactive: "File name to protect:"
```

Defaults: `encrypt` writes `FILE.enc`; `decrypt` removes a trailing `.enc` and
appends `.dec`, so it never writes the original name; `sign` writes
`FILE.sig`; `all` writes `FILE.enc` and `FILE.sig` and prints the size,
SHA-256, HMAC, output paths and signature self-check. With no command, the
tool prompts for a file name and runs `all` against `./keys`; if `./keys` is
missing it asks before generating keys and never generates them silently.

Exit codes: `0` success, `1` user error or `INVALID` signature, `2` argparse
usage error, `130` Ctrl+C. User errors print `error: ...` on stderr with no
traceback; genuine bugs are not swallowed.

## 12. Testing methodology

Every module is tested at the four required levels (V1–V4), described under
"What each test level verifies" in `docs/TEST_RESULTS.md`. In summary:
official vectors with their
source in `tests/vectors.py`; at least 1000 randomized comparisons against
reference implementations (200 for the file tool, for runtime); round trips;
and edge cases including empty input, block boundaries, invalid padding,
wrong lengths, tampered data and corrupted keys.

The final suite contains **594 tests** across nine files and passes in about
**119 seconds**; `tests/test_rules.py` contributes **132** of those tests and
passes in 0.14 s. Three tests are marked slow: the 1 MiB container round trip
(about 51 s of pure-Python AES), the 2048-bit RSA key cross-check, and the
interactive path that generates a 2048-bit key.

Two design choices keep the tests honest:

- **No test vector is edited to pass.** When a vector disagreed, the code was
  treated as wrong. Where the specification left a choice (for example, the
  CTR initial counter block), the test exercises the internal helper that can
  express the vector, and the public API keeps its fixed signature.
- **Reference libraries are test-only.** The AST checker enforces that
  `hashlib`, `hmac`, `cryptography`, `Crypto`, `random`, `math`, `sympy` and
  `gmpy2` never appear under `cse242crypto/`, and that no literal 256-entry
  table exists in `aes.py` or `gf256.py`. The checker is itself tested against
  synthetic snippets before being applied to the package.

## 13. Mutation testing

Tests can exist without being able to fail. Mutation testing addresses that:
a known defect is injected, the tests are run, and the defect must be caught.
After each run the file is restored and verified with an empty `git diff` and
`git status`, and `__pycache__` is removed.

| Area | Mutations | Outcome |
|---|---|---|
| RSA (C5) | swapped Garner terms; off-by-one padding length; corrupted DigestInfo byte; wrong `dp`; removed `p == q` rejection | all caught (4–20 failing tests each) |
| RSA hardening | `compare_digest` → `==`; comparison removed; invariant disabled; length/`s < n`/`k < 62` gates removed | all caught by spy and boundary tests |
| File tool (C6) | tag check skipped; constant IV; tag checked after decryption; key reuse allowed; off-by-one tag slice; file name signed instead of digest | all caught (2–10 failing tests each) |

The "tag checked after decryption" mutation is caught by a dedicated spy test,
not only by output-file checks, so the ordering itself is pinned. Full tables
are in `docs/DECISIONS.md` and `docs/AI_USAGE.md`.

## 14. CI validation

GitHub Actions runs the suite on Python 3.10, 3.11 and 3.12 for every push to
`main`. Each job installs the package with development extras, runs
`pytest -q` (slow tests included) and then runs the AST rule checker
explicitly. The last recorded green run for the implementation is
[run 48326190636](https://github.com/ahmedelhagryy/cse242crypto/actions/runs/48326190636)
on commit `d409df00c7c8b814f1530e168d95dcc1ea9354be`, green on all three
versions. Earlier phases are tagged `phase-0` through `phase-6`; each tag was
created only after CI was green.

The only CI annotation is a Node.js 20 deprecation notice emitted by the
checkout and setup actions. It is a runner-side warning and does not affect
the results.

## 15. Benchmark results

The benchmark is reproducible with `python bench/bench.py`
(`--csv PATH` writes the same numbers as CSV). It uses only the standard
library and calls the public API unchanged. Method: `time.perf_counter`
around one complete call, one untimed 1 KiB warm-up per operation, 3
repetitions per data size, 3 per RSA key generation, 20 per signature
operation. Throughput is plaintext bytes per second in MiB/s.

Environment:

| Property | Value |
|---|---|
| Python | 3.14.10 (CPython) |
| Operating system | Linux 7.2.15 (Kali), x86-64, glibc 2.43 |
| CPU | Intel Core i5-10300H @ 2.50 GHz |
| Logical CPUs | 8 |

### SHA-256 and HMAC-SHA256

| Operation | Size | Reps | Mean (s) | Median (s) | Throughput (MiB/s) |
|---|---:|---:|---:|---:|---:|
| SHA-256 | 1024 B | 3 | 0.0041 | 0.0042 | 0.238 |
| HMAC-SHA256 | 1024 B | 3 | 0.0036 | 0.0035 | 0.274 |
| SHA-256 | 65536 B | 3 | 0.1982 | 0.1908 | 0.315 |
| HMAC-SHA256 | 65536 B | 3 | 0.1760 | 0.1753 | 0.355 |
| SHA-256 | 262144 B | 3 | 0.7017 | 0.7124 | 0.356 |
| HMAC-SHA256 | 262144 B | 3 | 0.6800 | 0.6860 | 0.368 |

### AES-128-CBC

| Operation | Size | Reps | Mean (s) | Median (s) | Throughput (MiB/s) |
|---|---:|---:|---:|---:|---:|
| Encrypt | 1024 B | 3 | 0.0134 | 0.0135 | 0.073 |
| Decrypt | 1024 B | 3 | 0.0295 | 0.0299 | 0.033 |
| Encrypt | 65536 B | 3 | 0.8049 | 0.7925 | 0.078 |
| Decrypt | 65536 B | 3 | 1.8646 | 1.9052 | 0.034 |
| Encrypt | 262144 B | 3 | 3.2148 | 3.2122 | 0.078 |
| Decrypt | 262144 B | 3 | 7.1235 | 7.0536 | 0.035 |

### RSA-2048

| Operation | Reps | Mean (s) | Median (s) |
|---|---:|---:|---:|
| Key generation | 3 | 1.326910 | 1.263922 |
| Sign (1152-byte message) | 20 | 0.011978 | 0.011812 |
| Verify (1152-byte message) | 20 | 0.003569 | 0.003500 |

### File tool

| Operation | Size | Reps | Mean (s) | Median (s) | Throughput (MiB/s) |
|---|---:|---:|---:|---:|---:|
| Encrypt | 1024 B | 3 | 0.0181 | 0.0182 | 0.054 |
| Decrypt | 1024 B | 3 | 0.0326 | 0.0328 | 0.030 |
| Encrypt | 65536 B | 3 | 1.0247 | 1.0312 | 0.061 |
| Decrypt | 65536 B | 3 | 2.0338 | 2.0325 | 0.031 |
| Encrypt | 262144 B | 3 | 4.0558 | 4.0786 | 0.062 |
| Decrypt | 262144 B | 3 | 8.1790 | 8.2612 | 0.031 |

Total benchmark wall time: 108.3 s.

Observations:

- Decryption is about twice as slow as encryption because `InvMixColumns`
  and the inverse S-box cost more than the forward operations in pure Python.
- SHA-256 and HMAC-SHA256 both reach about 0.36 MiB/s. HMAC performs slightly
  more work (an inner and an outer hash), but the difference at these sizes is
  inside the run-to-run noise of three repetitions.
- RSA key generation varies with how many candidate primes Miller-Rabin
  rejects: one warm-up key took 0.68 s, while the timed mean over three runs
  was 1.33 s.
- A 1 MiB row is omitted deliberately. One CBC encryption of 1 MiB takes
  about 13 s and one decryption about 29 s, so including it in every
  benchmark would make the script take many minutes. The 1 MiB round trip is
  still covered by a slow test.
- The file tool is slightly slower than direct CBC because it also computes
  the HMAC, draws the IV, and performs atomic file writes with `fsync`.

For context, reference libraries are orders of magnitude faster: they run
AES and SHA-256 in C (often with hardware acceleration), while this project
executes every round in Python. The comparison is not a defect of the
implementation; it is the cost of implementing the algorithms from scratch in
an interpreted language. No algorithm was specialised to improve the numbers.

## 16. Security considerations

**Composition.** The file tool is encrypt-then-MAC with independent keys and a
tag that covers the header and ciphertext. The tag is verified with
`secrets.compare_digest` before decryption, so a forged or corrupted
container produces a clean error and no output. This makes the CBC
padding-oracle risk unreachable in the tool even though the raw mode API has
no oracle protection of its own.

**Key separation.** Reusing one key for AES and HMAC is refused, including the
prefix case. Key generation draws both keys from `secrets` and retries in the
negligible event of a collision.

**Entropy.** All keys, IVs and Miller-Rabin bases come from `secrets`, i.e.
the operating system CSPRNG. The project does not audit the OS source.

**RSA.** Raw RSA is textbook RSA: deterministic, unpadded and multiplicative,
so it must not be used for confidentiality. PKCS#1 v1.5 signatures are
deterministic and legacy; RSA-PSS would be the modern choice. There is no CRT
fault check, and the file tool compensates by verifying its own signatures.
The minimum accepted modulus is 512 bits for testing; production keys must be
2048 bits or more.

**Constant-time comparison.** Signature and MAC comparisons use
`secrets.compare_digest`; a spy test confirms `rsa.py` calls it and a
tag-order test confirms the file tool verifies before decrypting. The padding
check in `modes.py` compares bytes with `!=`, which short-circuits, but
padding bytes are not keyed secret material; the real risk is the oracle, and
the container removes it.

**Metadata.** The container does not encrypt or authenticate the file name,
and it does not hide the plaintext length (the ciphertext length reveals the
padded plaintext length). Timestamps and permissions are whatever the
filesystem assigns.

**File handling.** Secret key files are created with mode `0600` and never
exist with a looser mode. Outputs are written atomically. There is no file
locking and no symlink-race hardening; the existence check is best-effort.

**Audit status.** None of this has been independently reviewed. It is course
work, not a product.

## 17. Known limitations

1. **Performance.** Pure-Python AES is about 0.08 MiB/s encrypting and
   0.03 MiB/s decrypting; SHA-256/HMAC about 0.36 MiB/s. Large files are
   slow.
2. **Memory.** CBC loads the whole file, with peak memory around three times
   the file size. Hashing, HMAC, signing and tag verification stream in
   64 KiB chunks.
3. **No streaming CBC.** A chunked CBC implementation would bound memory but
   is out of scope.
4. **Container scope.** Contents and integrity only: no file-name or metadata
   protection, no length hiding, no compression.
5. **Key storage.** Keys are plain files, not a keystore; there is no
   passphrase-based key derivation.
6. **RSA caveats.** PKCS#1 v1.5 signatures, no CRT fault check, 512-bit
   minimum for tests, and raw RSA unsuitable for encryption.
7. **No oracle protection in the raw modes API.** Only the file tool's
   encrypt-then-MAC composition provides it.
8. **Best-effort atomicity.** No locking, no symlink-race defence, and the
   overwrite check is not atomic with the rename.
9. **Platform coverage.** CI covers CPython 3.10–3.12 on Linux; benchmarks
   were measured on CPython 3.14.10 on one machine, so absolute timings will
   differ elsewhere.
10. **Not audited.** The library must not be used to protect real secrets.

## 18. Future work

- Stream CBC (or use CTR) so container operations have bounded memory.
- Add RSA-PSS and OAEP, which are the modern padding schemes.
- Add a CRT fault check by extending the private key representation with the
  public exponent.
- Add an authenticated-encryption mode (AES-GCM) as a composition alternative.
- Add password-based key derivation (for example, scrypt or PBKDF2) for
  encrypted key files.
- Add constant-time padding validation and a hardening pass for file-system
  races.
- Extend CI to macOS and Windows, and add coverage reporting.
- Add formal property-based testing (Hypothesis) once dependencies are
  allowed.
- Add a small GUI or a batch mode for directories.

## 19. References

1. NIST, **FIPS 197** — *Advanced Encryption Standard (AES)*, 2001.
2. NIST, **SP 800-38A** — *Recommendation for Block Cipher Modes of
   Operation: Methods and Techniques*, 2001.
3. NIST, **FIPS 180-4** — *Secure Hash Standard (SHS)*, 2015.
4. H. Krawczyk, M. Bellare, R. Canetti, **RFC 2104** — *HMAC: Keyed-Hashing
   for Message Authentication*, 1997.
5. M. Nystrom, **RFC 4231** — *Identifiers and Test Vectors for
   HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512*, 2005.
6. K. Moriarty (ed.), **RFC 8017** — *PKCS #1: RSA Cryptography
   Specifications Version 2.2*, 2016.
7. R. Housley, **RFC 5652** — *Cryptographic Message Syntax (CMS)*, 2009
   (PKCS#7 padding examples).
8. NIST, **FIPS 186-4** — *Digital Signature Standard (DSS)*, 2013
   (probabilistic primality testing).
9. D. Eastlake 3rd, T. Hansen, **RFC 4086** — *Randomness Requirements for
   Security*, 2005 (entropy discussion).
10. Project repository: `docs/DECISIONS.md`, `docs/TEST_RESULTS.md`,
    `docs/EXPLAIN_rsa.md`, `docs/EXPLAIN_filetool.md`.
