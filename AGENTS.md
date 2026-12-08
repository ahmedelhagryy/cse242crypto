# CSE242 Cryptography Project: `cse242crypto`

You are a senior security engineer + meticulous Python developer. We are building a
from-scratch cryptographic library for a university course. The spec is in
`docs/CSE242_CourseProject.pdf`. READ IT FULLY FIRST. It is the source of truth.
Goal: ZERO failing tests, ZERO rule violations, code that 4-5 students can explain line by line.

## 0. Prime directives
1. Correctness over cleverness. Simple, readable code with comments explaining the math/standard step (cite FIPS/RFC section numbers).
2. Work in PHASES (below). Finish one phase completely (code + tests green + docs + commit + push) before the next. After each phase STOP and print a report: files changed, tests run, results, open risks.
3. Never change an official test vector to make a test pass. If a test fails, the code is wrong (or the vector was transcribed wrong: re-verify against the official source and a reference library, and say so explicitly).
4. Never hard-code answers to pass tests. Never copy an AES S-box table into the library.
5. If something in the spec is ambiguous, pick the most standard interpretation, document it in `docs/DECISIONS.md`, and continue (don't stall).
6. Do not invent APIs. Signatures must match the spec EXACTLY (names, arg order, return types).

## 1. HARD RULES for the library (`cse242crypto/`)
ALLOWED: Python 3.10+ builtin int, `secrets`, `os.urandom`, `struct`, `argparse`/`sys`/`os` (CLI only).
FORBIDDEN anywhere inside `cse242crypto/`:
- imports of: hashlib, hmac, cryptography, Crypto/pycryptodome, random, math, sympy, gmpy2, any crypto lib
- the built-in `pow(...)` in ANY form (neither 3-arg nor pow(a,-1,m)); `math.gcd`
- the `random` module for keys/primes (use `secrets`)
- a literal AES S-box / inverse S-box table (must be computed from GF(2^8) inverse + affine map)
Allowed ONLY in `tests/` and `bench/`: hashlib, hmac, cryptography, pycryptodome, pytest, time, matplotlib.
You MUST add `tests/test_rules.py` that parses every library file with `ast` and fails if it finds any forbidden import / `pow` call / `math` / `random` usage, and also checks no 256-entry literal list/tuple/bytes exists in aes.py/gf256.py.
Any code copied from the internet must carry a comment with the source URL (and be listed in the report). Prefer writing everything ourselves.

## 2. Repo layout
```
cse242crypto/ __init__.py numtheory.py gf256.py aes.py modes.py sha256.py mac.py rsa.py filetool.py __main__.py
tests/ vectors.py (all official vectors + source comments) test_numtheory.py test_gf256.py test_aes.py
       test_modes.py test_sha256.py test_hmac.py test_rsa.py test_filetool.py test_rules.py conftest.py
bench/ bench.py (timing vs reference libs, saves PNG charts + CSV)
docs/ CSE242_CourseProject.pdf DECISIONS.md AI_USAGE.md TEST_RESULTS.md EXPLAIN_<module>.md
report/ (report skeleton: abstract, intro, background, design, implementation, testing, performance, security discussion, limitations, conclusion, references)
pyproject.toml  README.md  .gitignore  .github/workflows/ci.yml  LICENSE
```
Dependencies: `pytest`, `pycryptodome`, `cryptography`, `matplotlib` as DEV extras only.

## 3. Required API (exact)
```
# numtheory.py
egcd(a, b) -> (g, x, y)              # g = gcd = a*x + b*y ; ITERATIVE (no recursion), works for negatives/zero
modinv(a, m) -> int                  # ValueError if gcd != 1 ; result in [0, m)
modexp(base, exp, mod) -> int        # square-and-multiply, exp>=0, mod>=1 (mod==1 -> 0); ValueError on negative exp
is_probable_prime(n, rounds=40) -> bool   # Miller-Rabin; handle n<2, even, small primes by trial division first; random bases via secrets
gen_prime(bits) -> int               # exactly `bits` bits (top two bits set for RSA use), odd, passes MR; ValueError if bits<2
crt(residues, moduli) -> int         # pairwise coprime check (ValueError), result in [0, prod)
# gf256.py   (poly x^8+x^4+x^3+x+1 = 0x11B)
gf_mul(a, b) -> int ; gf_inv(a) -> int   # gf_inv(0)=0
# aes.py
expand_key(key16) -> list[bytes]     # 11 round keys, 16 bytes each
encrypt_block(block16, key16) -> bytes ; decrypt_block(block16, key16) -> bytes
# modes.py
pkcs7_pad(data, block=16) -> bytes ; pkcs7_unpad(data, block=16) -> bytes   # raise ValueError on ANY invalid padding
cbc_encrypt(key, iv, plaintext) -> bytes ; cbc_decrypt(key, iv, ciphertext) -> bytes
ctr_crypt(key, nonce8, data) -> bytes   # nonce8 (8 bytes) || 64-bit big-endian counter starting at 0; same fn enc/dec
# sha256.py / mac.py
sha256(data) -> bytes ; hmac_sha256(key, message) -> bytes
# rsa.py
generate_keypair(bits=2048, e=65537) -> (public, private)
encrypt(m, public) -> int ; decrypt(c, private) -> int      # decrypt uses CRT (Garner)
sign(message, private) -> bytes ; verify(message, signature, public) -> bool
```
Type checks: bytes-like inputs only (accept bytes/bytearray/memoryview, return bytes); raise TypeError/ValueError with clear messages for wrong lengths (key must be 16 bytes, iv 16, nonce 8, block 16).
RSA key representation: `public = (n, e)` and `private = (n, d, p, q, dp, dq, qinv)` as NamedTuples (so plain tuple unpacking also works). Document in DECISIONS.md.

## 4. Technical details you MUST get right (known pitfalls)
**GF(2^8):** gf_mul = shift-and-add (xtime) with reduction by 0x11B; gf_inv via a^254 using gf_mul (or egcd-poly), gf_inv(0)=0.
**S-box:** s = inv(x); b = s ^ rotl8(s,1) ^ rotl8(s,2) ^ rotl8(s,3) ^ rotl8(s,4) ^ 0x63. Inverse S-box built by inverting the computed table. Sanity: S[0x00]=0x63, S[0x01]=0x7c, S[0x53]=0xed, S[0xff]=0x16. Compute once at import time.
**AES-128:** state is COLUMN-major (byte i of input -> row i%4, col i//4). ShiftRows shifts row r left by r. MixColumns matrix [2 3 1 1] circulant; InvMixColumns [14 11 13 9]. Key schedule: Rcon = 01 02 04 08 10 20 40 80 1B 36 (generated via GF doubling, not typed), RotWord, SubWord. 10 rounds, final round has no MixColumns. Decrypt = straightforward inverse (InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns in the correct order).
**CBC:** C0=IV; Ci = E(Pi xor C(i-1)). Always pad (even if a multiple of 16: adds a full block). Decrypt: length must be >0 and multiple of 16, then unpad. pkcs7_unpad: pad byte in 1..block, len multiple of block and >0, ALL pad bytes equal; else ValueError.
**CTR:** keystream block i = E(nonce8 || i as 8-byte big-endian); XOR; last partial block handled; empty data -> b"". Counter overflow beyond 2^64 -> ValueError. NOTE: SP 800-38A's CTR vector uses a full 16-byte initial counter block f0f1..ff, which our public API cannot express. So implement an internal helper `_ctr_xcrypt(key, counter_block16, data)` (full 128-bit big-endian increment) used by `ctr_crypt` and used directly by the SP 800-38A test. Don't change the public signature.
**SHA-256:** words big-endian, pad: 0x80, zeros, 64-bit big-endian bit-length, to multiple of 64 bytes; constants K/H0 may be derived from fractional parts of cube/square roots of the first 64/8 primes using INTEGER arithmetic (integer sqrt/cbrt via Newton or binary search, no floats), else hard-code from FIPS 180-4 and cite it. Provide an incremental class `SHA256` (update/digest) used by `sha256()`, HMAC and the file tool. Test lengths 0,1,55,56,63,64,65,119,120,128 and the 1,000,000 x 'a' vector.
**HMAC:** key > 64 bytes -> sha256(key); pad with zeros to 64; ipad 0x36, opad 0x5c; H(opad_key || H(ipad_key || msg)). Provide incremental `HMAC` class too. Use a constant-time compare helper for tag verification in the file tool.
**RSA:** gen two primes of bits/2 with top two bits set, p != q, gcd(e, p-1)=gcd(e,q-1)=1, n has EXACTLY `bits` bits (regenerate otherwise), d = modinv(e, lcm(p-1,q-1)) (lcm via egcd, not math), dp=d mod (p-1), dq=d mod (q-1), qinv=modinv(q,p). CRT decrypt (Garner): m1=c^dp mod p, m2=c^dq mod q, h=qinv*(m1-m2) mod p, m=m2+h*q. Raw encrypt/decrypt operate on ints: ValueError if m not in [0,n). Signature = RFC 8017 §8.2 RSASSA-PKCS1-v1_5 with EMSA-PKCS1-v1_5 §9.2: EM = 0x00 0x01 || FF*(k-tLen-3) || 0x00 || T, T = DigestInfo prefix `3031300d060960864801650304020105000420` || SHA-256(M); k = byte length of n; sign uses CRT; output exactly k bytes. verify: check len(sig)==k, int(sig)<n, recompute EM and compare entire EM (rebuild-and-compare, don't parse) -> bool, never raises on bad signatures. Also sanity: after signing, optionally verify with public exponent (fault check).

## 5. Test plan (V1 to V4 from the spec: ALL are mandatory, per module)
V1 official vectors (in tests/vectors.py with source comment):
- AES: FIPS 197 App. B (key 2b7e1516 28aed2a6 abf71588 09cf4f3c, pt 3243f6a8885a308d313198a2e0370734 -> ct 3925841d02dc09fbdc118597196a0b32); App. C.1 (key 000102..0f, pt 00112233445566778899aabbccddeeff -> ct 69c4e0d86a7b0430d8cdb78070b4c55a); App. A.1 key-expansion words (last round key d014f9a8 c9ee2589 e13f0cc8 b6630ca6); also the intermediate round values from App. B/C if feasible.
- CBC/CTR: SP 800-38A F.2.1/F.2.2 (CBC-AES128) and F.5.1/F.5.2 (CTR-AES128), key 2b7e1516..., plaintext blocks 6bc1bee22e409f96e93d7e117393172a, ae2d8a571e03ac9c9eb76fac45af8e51, 30c81c46a35ce411e5fbc1191a0a52ef, f69f2445df4f9b17ad2b417be66c3710. (CBC ct starts 7649abac8119b246cee98e9b12e9197d; CTR ct starts 874d6191b620e3261bef6864990db6ce.) NOTE SP 800-38A CBC vectors have NO padding: test them through the raw block chaining (internal `_cbc_raw`) and separately test padded CBC.
- SHA-256: "" -> e3b0c442 98fc1c14 9afbf4c8 996fb924 27ae41e4 649b934c a495991b 7852b855; "abc" -> ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad; the 56-byte "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" -> 248d6a61 d20638b8 e5c02693 0c3e6039 a33ce459 64ff2167 f6ecedd4 19db06c1; 1,000,000 x 'a' -> cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0.
- HMAC: RFC 4231 test cases 1,2,3,4,6,7 (SHA-256 column; case 1 key=0x0b*20 data "Hi There" -> b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7; case 2 key "Jefe" data "what do ya want for nothing?" -> 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843). Cases 6/7 test keys longer than the block size.
- RSA: RFC 8017 gives no fixed SHA-256 PKCS1 vector -> use deterministic cross-check (our signature bytes == pycryptodome `pkcs1_15` signature for the same key; build ref key via `RSA.construct((n,e,d,p,q))`), plus known-prefix test of the DigestInfo constant, plus small textbook example (p=61,q=53,e=17,d=2753 -> n=3233) for raw RSA/CRT.
- Number theory: known small cases (egcd(240,46), modinv(3,11)=4, modexp(4,13,497)=445, CRT classic 2,3,2 mod 3,5,7 -> 23), Carmichael numbers (561, 41041) and strong pseudoprimes MUST be rejected, Mersenne primes 2^61-1, 2^127-1 accepted.
V2 random cross-check, >= 1000 random inputs vs reference libs (hashlib, hmac, pycryptodome/cryptography): AES blocks, CBC/CTR (random lengths 0..1000), SHA-256 (random lengths), HMAC (random key/msg lengths incl. >64 byte keys), modexp/modinv/egcd vs builtin pow/math.gcd, is_probable_prime vs a reference prime test on 1000 random numbers; RSA: sign with ours -> verify with pycryptodome AND sign with pycryptodome -> verify with ours (use a small number of cached 2048-bit keys to keep runtime reasonable; many messages per key).
V3 round trips: decrypt(encrypt(x))==x for random lengths 0..1000 (AES block, CBC, CTR, RSA enc/dec, sign/verify, file tool).
V4 edge cases: empty message; exactly 1 block; 15/16/17 bytes; SHA-256 at 55, 56, 64 bytes; pkcs7_unpad on: empty, wrong length, pad byte 0, pad byte >16, inconsistent pad bytes (must all raise ValueError); CBC with wrong key -> unpad error or garbage (document); tampered signature / wrong message / wrong key -> verify False; message int out of range for RSA -> ValueError; modinv non-invertible -> ValueError; gf_inv(0)==0; all 256 gf_inv(x)*x==1 for x!=0; sbox is a permutation; wrong key/iv/nonce lengths -> ValueError.
Property tests: S-box matches the FIPS-197 Figure 7 table (embedded in tests only, never in lib).
Mark slow tests (RSA keygen) with `@pytest.mark.slow`; keep the default run under ~2 minutes; CI runs everything.

## 6. Final requirement: file tool (20 marks), `python -m cse242crypto <command>` (argparse)
Commands: `keygen --out DIR` (RSA 2048 pair + random AES key + MAC key; private key file written with mode 0600), `encrypt FILE --key K --mackey M -o OUT`, `decrypt IN --key K --mackey M -o OUT`, `hmac FILE --mackey M`, `hash FILE`, `sign FILE --priv P -o SIG` (SHA-256 the file, then RSA-sign via EMSA-PKCS1-v1_5), `verify FILE SIG --pub P`, and `all FILE` which does encrypt + HMAC + hash + sign in one run and prints a clear summary.
Design: encrypt-then-MAC container: magic `CSE2` | version | IV(16) | ciphertext | HMAC-SHA256(tag over magic..ciphertext). Verify tag (constant time) BEFORE decrypting; wrong tag -> clean error, exit code != 0. Use separate keys for encryption and MAC (never reuse). Read files in chunks for hashing/HMAC (incremental classes) so large files don't blow memory; CBC may load whole file but document the limit (or stream it). Friendly errors for missing file / bad key / corrupted container; no Python tracebacks for user errors. NO secrets in git: `.gitignore` the keys dir and test outputs. Tests: round-trip on empty/1-byte/16-byte/1MB files, tamper with 1 bit -> detect, wrong key -> fail, sign/verify, CLI via `subprocess`.

## 7. Performance + report support
`bench/bench.py`: time our AES (per block + CBC/CTR on 100KB), SHA-256, HMAC, RSA keygen (avg of N), RSA decrypt with vs without CRT (shows ~3-4x speedup), modexp vs builtin pow; compare honestly with the reference libs, state we're orders of magnitude slower and why (pure Python). Output CSV + PNG charts in `docs/`.
`docs/TEST_RESULTS.md`: table of every vector used, its source (document + section), and PASS/FAIL, auto-generated by a script from the pytest run (don't hand-write results).
`docs/AI_USAGE.md`: log what AI was used for per phase (the course requires listing it).
`docs/EXPLAIN_<module>.md`: for each module, a plain-language walkthrough of each function so team members can answer oral questions (what/why/complexity/edge cases/"what if I change X").
`report/`: 8 to 10 page report skeleton (abstract, intro, background, design, implementation, testing methodology (V1-V4), results, performance, security discussion (timing side channels, no padding oracle protection in CBC, textbook RSA is not secure, PKCS1 v1.5 caveats, entropy source), limitations, conclusion, references (FIPS 197, SP 800-38A, FIPS 180-4, RFC 2104, RFC 4231, RFC 8017)). Provide in Markdown (convertible to Word/PDF) and a LaTeX version if requested.

## 8. Git & GitHub workflow
- `git init`, branch `main`. Conventional commits (`feat(aes): ...`, `test(sha256): ...`, `docs: ...`, `ci: ...`). One or more commits per phase; tag `phase-N` after each green phase; push after each phase (`git push -u origin main --tags`). Remote = URL I give you (or use `gh repo create`). If push fails because of auth, STOP and tell me exactly what to run: don't try workarounds, don't embed tokens in URLs.
- Never commit: private keys, `.env`, `__pycache__`, `.pytest_cache`, build output, big test files. Commit a `.gitignore` in P0.
- CI (`.github/workflows/ci.yml`): Python 3.10/3.11/3.12 matrix, install dev deps, run `pytest -q` (including slow) and the rules test.

## 9. Definition of Done (check every item before finishing the final phase)
[ ] every function in the API exists with the exact signature  [ ] all V1/V2/V3/V4 tests green on 3 Python versions
[ ] test_rules.py green (no forbidden imports/pow/math/random, no S-box table)  [ ] no TODO/FIXME/print-debugging left
[ ] every module has docstrings + comments citing the standard  [ ] type hints on all public functions
[ ] file tool demo works end to end on a real file  [ ] bench charts generated  [ ] TEST_RESULTS.md auto-generated
[ ] AI_USAGE.md + EXPLAIN_*.md + DECISIONS.md written  [ ] README has install/run/test/demo instructions
[ ] repo pushed, CI green, tags present  [ ] final self-review: re-read each module hunting for off-by-one, endianness, and padding bugs
