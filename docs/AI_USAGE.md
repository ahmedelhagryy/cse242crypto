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

## Phase 5 — RSA (C5, 2026-12-09)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the P5 test vectors, the V1–V4 RSA tests, and the `rsa.py` API
  stub.
- Implementing key generation, CRT decryption/signing, EMSA-PKCS1-v1_5 and
  the verification path.
- Running the TDD, cross-check, mutation and boundary checks listed below.
- Drafting the P5 entries in `docs/DECISIONS.md`, this log, and
  `docs/EXPLAIN_rsa.md`.

**What the AI was not used for**

- No reference library is imported inside `cse242crypto/`; pycryptodome is
  used only in tests.
- No test vector was changed or invented to make a test pass. The textbook
  example is a given input, and the RFC 8017 DigestInfo prefix was rebuilt
  from DER pieces in the test.
- No test was relaxed to hide a failure. The stub run failed for the expected
  reason (`NotImplementedError`), not because of import or collection errors.

**Verification performed**

- Test-first run: **51 failed, 30 errors, 0 passed**; every failure came from
  the `NotImplementedError` stub. No test passed before the implementation.
- After implementation: `tests/test_rsa.py` **81/81** passed; full suite
  **537/537** passed; `tests/test_rules.py` **132/132** passed.
- Cross-checks: 1000 random messages matched pycryptodome's PKCS#1 v1.5
  signature, both verification directions passed, and a slow 2048-bit key was
  cross-checked. The reference key was built from our `n, e, d, p, q` and its
  `dp`, `dq`, `invq` were asserted equal to ours.
- Boundary checks: a 496-bit key (k=62) signs and verifies; a 488-bit key
  (k=61) raises on signing and returns `False` on verification. The tests
  assert the exact modulus bit lengths before use.
- Mutation checks, each run after deleting `__pycache__` and each restored
  with a clean `git diff`/`git status`:
  1. swapped `m1`/`m2` in Garner: **12 tests failed**;
  2. padding length `k-tLen-3` -> `k-tLen-2`: **8 tests failed**;
  3. corrupted DigestInfo OID byte: **4 tests failed**;
  4. `dp = d % p`: **20 tests failed** (structural validation plus signature
     checks);
  5. removed the `p == q` rejection: the new 100-attempt keygen test failed
     (the fake prime then makes `modinv(q, p)` raise instead of the expected
     `RuntimeError`).
- Final clean gate: after the last restore, `tests/test_rsa.py` 81/81, the
  full suite 537/537 and `tests/test_rules.py` 132/132 passed, with
  `git status --porcelain` empty.

**Team follow-up**

Each member must be able to explain: why `d` is computed modulo
`lcm(p-1, q-1)` rather than `phi(n)`, the exact CRT/Garner formula, why
signing also uses CRT, the DER DigestInfo prefix and the `k >= tLen + 11`
boundary, why signatures are exactly `k` bytes and keep leading zeros, why
verification rebuilds and compares the whole EM instead of parsing it, the
`TypeError`/`ValueError` versus `False` semantics, why there is no CRT fault
check, and why textbook RSA and PKCS#1 v1.5 have security caveats.

## Phase 6 pre-step — approved P5 hardening (2026-12-09)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

This was an explicitly approved cross-phase edit to the already tagged P5
module, requested before P6 feature work. The `phase-5` tag was not moved.
Scope: `cse242crypto/rsa.py`, `tests/test_rsa.py`, and the documentation
listed here.

**What the AI was used for**

- Inspecting the AST rules checker and confirming that `secrets` is allowed
  (`FORBIDDEN_MODULES` in `tests/rules_checker.py`, plus the explicit
  `import secrets` case in `tests/test_rules.py`).
- Auditing `mac.py` and `modes.py` for hand-written comparisons (report only;
  neither file was modified).
- Proving that `numtheory.gen_prime` forces the top two bits, which makes the
  `n.bit_length()` retry unreachable.
- Writing the failing tests first, then the patch, then the mutation matrix.

**What the AI was not used for**

- No test was relaxed. Four new tests were written and failed before the
  patch for the expected reasons.
- No checker rule was changed to accommodate the patch.
- No `_util.py` was created; the earlier shared-helper proposal was
  superseded by using `secrets.compare_digest` directly.

**Verification performed**

- Test-first run: **4 failed, 81 passed**. The failures were exactly the four
  intended gaps: `compare_digest` not called (0 calls), the hash running on a
  wrong-length signature (4096 bytes), the hash running on a too-small modulus
  (13 bytes of message), and the bit-length retry producing the generic
  `RuntimeError` instead of the invariant error.
- After the patch: `tests/test_rsa.py` **85/85**, full suite **541/541**,
  `tests/test_rules.py` **132/132**.
- Mutation checks, each after deleting `__pycache__` and each restored with an
  empty `git diff` / `git status`:
  1. `compare_digest` -> `==`: the spy test failed (0 calls);
  2. drop the comparison (`return True`): 12 tests failed;
  3. invariant `raise` -> `continue`: the bit-length test failed;
  4. remove the length gate: the pre-hash spy test failed;
  5. move the length gate after the hash: the pre-hash spy test failed;
  6. remove the `s >= n` gate: the pre-hash spy test failed;
  7. remove the `k < 62` gate from `verify`: the small-modulus spy test
     failed.
- Final clean gate: 85/85 RSA, 541/541 full, 132/132 rules, clean working
  tree, before pushing.

**Team follow-up**

Each member must be able to explain: why `secrets.compare_digest` is
preferred to `==` even though a signature is public, why the message type
check must come before the signature gates, why the length and `s < n` gates
are safe to evaluate before hashing, why the small-modulus gate matters, why
the `gen_prime` top-two-bits contract makes the modulus retry unreachable,
and why the repeated-value keygen test (not the property test) is the guard
for removing the `p == q` check.

## Phase 6 — File tool (C6, 2026-12-09)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Auditing the prerequisites before writing code: `mac.HMAC` has
  `update`/`digest` and `sha256.SHA256` has `update`/`digest`, so the tool can
  stream without modifying frozen modules.
- Writing the P6 tests and the API stub first, then the implementation of
  `filetool.py` and `__main__.py`.
- Running the mutation matrix and the clean gates, and drafting the docs.

**What the AI was not used for**

- No P0–P5 module was modified. The only cross-phase change in this phase is
  the previously approved P6 pre-step.
- No dependency, CI, `pyproject.toml` or rule-checker change.
- No reference library inside the package; pycryptodome/hashlib/hmac appear
  only in tests.

**Test-first evidence**

Stub run: **18 failed, 1 passed, 33 errors**. All 150 recorded failure
reasons were `NotImplementedError` (no import or collection errors). The one
passing test was the `.gitignore` hygiene check, which does not call the stub.
Fixture setup errors are the session keygen fixture raising
`NotImplementedError`.

**Final results**

- `tests/test_filetool.py`: **53 passed** (52 before the tag-order test).
- Full suite: **594 passed** (541 previous + 53 new).
- `tests/test_rules.py`: **132 passed**.

**Mutation results**

Each mutation was applied after deleting `__pycache__`, exercised with
`pytest -q tests/test_filetool.py -m "not slow"`, then restored with
`git checkout` and an empty diff/status check:

1. skip tag verification: 7 tests failed (wrong MAC key, tag flips, tag-order
   spy);
2. constant IV: container-layout and IV-uniqueness tests failed;
3. verify the tag after decrypting: the tag-order spy test failed;
4. allow AES key == MAC key: both key-separation tests failed;
5. off-by-one in the tag slice: 10 round-trip tests failed;
6. sign the file name instead of the digest: the pycryptodome cross-check,
   `all`, modified-file and CLI tests failed.

Post-restore gate: 53/53 filetool, 594/594 full, 132/132 rules, clean tree.

**CLI and interactive checks**

Subprocess tests cover the full workflow, exit codes 0/1/2, the `error:`
prefix with no traceback, interactive mode with existing keys, the
"no keys / answer n" and "no keys / answer y" paths, and running from a
different working directory. A live demo transcript is included in the
phase-6 report.

**Team follow-up**

Each member must be able to explain: the CSE2 byte layout and why the tag
covers the header; why encrypt-then-MAC is used and why the tag is checked
before CBC; why AES and MAC keys must be separate (and why a prefix counts as
reuse); how the 64 KiB streaming works for hash/HMAC/sign/tag-check versus
why CBC needs the whole file; how atomic writes and the overwrite policy
work; exactly which failures exit 0/1/2/130; and why the `.sig` is over the
digest and not over the file name.

## Phase 7 — Documentation, benchmarks and final report (2026-12-09)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Adding `bench/bench.py`, a standard-library-only benchmark harness that
  calls the public API (SHA-256, HMAC-SHA256, AES-CBC, RSA-2048, file tool).
- Running the benchmark and copying the measured tables into
  `docs/TEST_RESULTS.md` and `docs/REPORT.md`.
- Collecting the real test counts (`pytest --collect-only -q`,
  `pytest -q`, `pytest -q tests/test_rules.py`), the CI run URL and the phase
  tags, and writing the two documents plus the P7 sections in `DECISIONS.md`,
  this log and the README.
- Reviewing the P7 diff and confirming that no frozen file changed.

**What the AI was not used for**

- No file under `cse242crypto/` was modified, and no existing test was
  modified. P7 is documentation plus one benchmark script.
- No benchmark result was estimated: every number in the documents comes from
  the run recorded below, including the slow ones.
- No dependency, CI workflow or AST-checker change was made. `bench/bench.py`
  imports only the standard library and the package.

**Verification performed**

- Starting state: clean tree, branch `main`, HEAD `d409df0`, exact tag
  `phase-6` locally and on `origin`.
- Full suite: **594 passed** in 119 s (3 slow). Rules file: **132 passed** in
  0.14 s. Per-file counts were collected with
  `pytest --collect-only -q <file>` and sum to 594.
- Benchmark: `python bench/bench.py --csv /tmp/opencode/p7-bench.csv` on
  CPython 3.14.10, Linux x86-64, Intel Core i5-10300H. Total wall time
  108.3 s. Results are reproduced in `docs/TEST_RESULTS.md` and
  `docs/REPORT.md`; the CSV is generated outside the repository and not
  committed.
- Scope check: `git diff --stat` against `d409df0` shows only `README.md`,
  `docs/TEST_RESULTS.md`, `docs/REPORT.md`, `docs/DECISIONS.md`,
  `docs/AI_USAGE.md` and the new `bench/bench.py`. `git status` is otherwise
  clean, and no key, container, signature or benchmark output is tracked.
- `phase-6` was not moved, recreated or deleted.

**Team follow-up**

Each member should be able to explain: why the benchmark uses fixed public
keys and messages (no secrets in results), why 1 MiB is excluded and where it
is covered instead, why decryption is about twice as slow as encryption, why
RSA key-generation time varies, why the file tool is slightly slower than raw
CBC, and why the report explicitly says the library is not audited and not
production-grade.
