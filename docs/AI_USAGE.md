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
