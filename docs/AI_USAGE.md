# AI Usage Log

The course permits AI assistants if their use is listed and every line can be
explained by the team. This file records the tools and the purpose per phase.

## Phase 0 — Scaffolding (2026-12-08)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the phase plan and the repository/P0 checklist from AGENTS.md and
  `docs/CSE242_CourseProject.pdf`.
- Drafting `pyproject.toml`, `.gitignore`, `README.md`, `LICENSE` and the CI
  workflow.
- Drafting the AST rule checker and its synthetic-snippet tests in
  `tests/test_rules.py` / `tests/rules_checker.py`.
- Drafting the initial `docs/DECISIONS.md` and this usage log.

**What the AI was not used for**

- No cryptographic algorithm was implemented in P0.
- No official test vector was invented, altered or hard-coded to pass a test.
- No reference-library code was copied into `cse242crypto/`.

**Verification performed**

- The test-first run showed the expected failures because the rule checker was
  still a stub, then passed after the checker was implemented.
- `python -m pytest -q` and `python -m pytest -q tests/test_rules.py` were run
  on the local interpreter.

**Team follow-up**

Every team member must be able to explain the rule checker, the packaging
decisions and the CI workflow during the oral demo. The AI output is treated as
a draft, not as an authoritative source.

## Phase 1 — Number theory (2026-12-08)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the V1–V4 number-theory tests, including the 1000-input random
  cross-checks and edge cases.
- Adding the fixed number-theory vectors and their sources to
  `tests/vectors.py`.
- Drafting the iterative extended Euclid, modular inverse, square-and-multiply
  exponentiation, Miller–Rabin, prime generation and CRT implementation.
- Drafting the P1 entries in `docs/DECISIONS.md` and this log.

**What the AI was not used for**

- No official AES/mode/hash/RSA vector was used or altered in P1.
- The implementation does not call `pow`, `math.gcd`, `random` or any crypto
  library; this is enforced by `tests/test_rules.py`.
- No test was weakened to make the implementation pass.

**Verification performed**

- Tests were written first against a stub; the first run failed with
  `NotImplementedError`.
- After implementation, `tests/test_numtheory.py` passed 34/34 and the full
  suite passed 90/90.
- Random cross-checks compared against Python `pow`/`math.gcd` and
  pycryptodome `isPrime` in tests only.

**Team follow-up**

Each member must be able to derive the extended-Euclid identity, explain the
Miller–Rabin witness loop and the CRT formula, and justify the edge-case
decisions during the oral demo.

## P1 hardening — AST rule checker (2026-12-08)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the hardening meta-tests for nested tables, concatenations, dict
  values, `bytes.fromhex`, `bytes(comprehension)`, `__pow__`, additional
  forbidden module roots, `eval`/`exec`/`compile`, non-constant dynamic
  imports and builtins lookups.
- Extending `tests/rules_checker.py` to flatten nested tables, count leaves,
  scan every package module, resolve builtins aliases and detect the new
  forbidden constructs.
- Recording the checker interpretation in `docs/DECISIONS.md`.

**What the AI was not used for**

- No cryptographic algorithm or official test vector was added or changed in
  this hardening step.
- No test was weakened; the existing false-positive tests stayed green.

**Verification performed**

- The new tests were written first: they failed against the old checker
  (64 failures) for the expected detection gaps.
- After hardening, `tests/test_rules.py` passed 132/132 and the full suite
  passed 166/166.
- `scan_package(cse242crypto)` returned no violations.
- Manual probes confirmed both hostile and benign forms behave as intended.

**Team follow-up**

Each member must be able to explain how the leaf counter handles nested
lists/tuples, why computed tables are allowed, and why the checker is a guard
rather than a security boundary.

## Phase 2 — GF(2^8) and AES-128 (2026-12-08)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the V1–V4 GF(2^8) and AES-128 tests.
- Adding the FIPS 197 vectors (Appendices B, C.1, A.1, §4.2.1 and Figure 7)
  to `tests/vectors.py`.
- Drafting the shift-and-add field arithmetic, `a^254` inversion, computed
  S-box/inverse S-box, key expansion, encryption and decryption.
- Drafting the P2 entries in `docs/DECISIONS.md` and this log.

**What the AI was not used for**

- No S-box table was copied into `cse242crypto/`; the library computes it.
- No official vector was invented or altered to make a test pass.
- No test was weakened. The FIPS 197 S-box is embedded only in the test file.
- No reference-library code was copied into the package.

**Verification performed**

- Tests were written first against stubs; the first P2 run failed with
  `NotImplementedError` (and the empty-S-box assertion), as expected.
- The GF examples, all 256 S-box entries, the full key schedule and both FIPS
  ciphertexts were independently re-derived and cross-checked with pycryptodome
  before being used.
- After implementation, `tests/test_gf256.py` and `tests/test_aes.py` passed
  65/65, the full suite passed 231/231, and `tests/test_rules.py` passed
  132/132.
- 1000 random AES blocks were compared with pycryptodome in both directions.

**Team follow-up**

Each member must be able to explain the xtime reduction, the `a^254` inverse,
the affine S-box construction, the column-major state, the key schedule and the
inverse-cipher ordering.

## Phase 3 — CBC, CTR and PKCS#7 (2026-12-08)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the V1–V4 mode tests, including the SP 800-38A CBC/CTR vectors and
  the PKCS#7 edge cases.
- Adding the P3 vectors and their sources to `tests/vectors.py`.
- Drafting PKCS#7 padding/unpadding, raw CBC chaining, the padded CBC API and
  CTR with the 64-bit public / 128-bit internal counter design.
- Drafting the P3 entries in `docs/DECISIONS.md` and this log.

**What the AI was not used for**

- No official vector was invented, altered or weakened to make a test pass.
- No reference library is imported by `cse242crypto/modes.py`.
- No padding-oracle mitigation or constant-time padding check was invented for
  the standalone CBC API; this limitation is documented instead.

**Verification performed**

- Tests were written first against stubs; the first P3 run produced 83 failed
  tests, all with the expected `NotImplementedError` from the missing mode
  functions.
- The SP 800-38A CBC/CTR values were independently checked with pycryptodome
  and with a separate ECB-based CBC chain before use.
- After implementation, `tests/test_modes.py` passed 90/90, the full suite
  passed 321/321, and `tests/test_rules.py` passed 132/132.
- V2 compares 1000 random CBC inputs with pycryptodome and 1000 random CTR
  inputs with `cryptography`; V3 covers random lengths 0..1000.

**Team follow-up**

Each member must be able to explain the PKCS#7 padding formula and validation,
the CBC chaining equations, why padding is always added, the CTR counter block
layout (`nonce8 || counter`) and the difference between the public 64-bit
counter and the internal full-width SP 800-38A counter.

## Phase 4 — SHA-256 and HMAC-SHA256 (C4, 2026-12-08)

**Phase numbering note:** C3 was implemented early and is tagged `phase-3`.
This phase delivers the plan's P3 content (C4) and is tagged `phase-4`. The
existing `phase-3` tag was not moved or overwritten.

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the V1–V4 SHA-256 and HMAC tests, including the FIPS 180-4 example
  messages, the 1,000,000-byte vector and the RFC 4231 cases.
- Adding the C4 vectors and their sources to `tests/vectors.py`.
- Drafting the SHA-256 compression function, padding, incremental `SHA256`
  class, RFC 2104 HMAC construction and incremental `HMAC` class.
- Drafting the phase-reordering note and the C4 entries in
  `docs/DECISIONS.md` and this log.

**What the AI was not used for**

- No official vector was invented, altered or weakened to make a test pass.
- No reference library is imported by `cse242crypto/sha256.py` or
  `cse242crypto/mac.py`.
- No test was relaxed to hide a failure. The one initially passing C4 test is
  a vector-integrity check that only inspects the RFC 4231 key lengths.

**Verification performed**

- Tests and stubs were written first. The first C4 run produced **120 failed**
  tests and one passing vector-integrity check; every failure was the expected
  `NotImplementedError` from the missing SHA-256/HMAC functions, with no
  import, collection or fixture errors.
- The FIPS 180-4 and RFC 4231 expected values were independently re-derived
  with `hashlib.sha256` and `hmac` before being committed. All C4 vectors were
  re-checked again after implementation by reconstructing the message from the
  vector payload.
- An additional independent fuzz run compared 200 random SHA-256 messages up
  to 200 KB and 200 random HMAC key/message pairs up to 50 KB with the
  reference libraries, including 63/64/65-byte keys and non-destructive
  digest/update-after-digest behaviour.
- After implementation, `tests/test_sha256.py` and `tests/test_hmac.py` passed
  **121/121**, the full suite passed **456/456**, and `tests/test_rules.py`
  passed **132/132**.

**Team follow-up**

Each member must be able to explain the 64-byte block and 512-bit chunking,
the `0x80 || zeros || 64-bit length` padding, the 64-round compression
function and word schedule, why the K/H0 constants are cited rather than
derived, the RFC 2104 ipad/opad construction, the long-key hashing rule, and
why `digest()` copies the state instead of consuming it.
