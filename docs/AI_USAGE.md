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

## Post-P7 hardening — H1 and H2 (2026-12-10)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

This work continues on the `hardening` branch after `phase-7`. The course
deliverable (`main` at `563c0c5`) and the `phase-7` tag were not moved. H1 and
H2 change only `cse242crypto/filetool.py` and `tests/test_filetool.py`; no
algorithm module and no official vector changed. H3/H4/H5 were deliberately
not attempted (no authoritative specification for H5).

### H1 — decrypt from one authenticated snapshot (commit `c00bd4e`)

**What the AI was used for**

- Writing the H1 tests and changing `decrypt_file` to open the container once,
  use `os.fstat` on that descriptor, read one in-memory `snapshot`, and run the
  HMAC and the CBC decryption over the same bytes.
- Removing the previous second `open`/`seek`/`read` of the ciphertext, so the
  authenticated bytes and the decrypted bytes cannot come from different reads.

**What the AI was not used for**

- No change to the container format, the key files, the CLI or any public
  signature.
- No test was weakened to make H1 pass; the official vectors were untouched.

**Verification performed**

- `git show c00bd4e` confirms the commit touches exactly
  `cse242crypto/filetool.py` and `tests/test_filetool.py`.
- The committed hardening archive was recorded green on the full suite; in the
  current worktree the full suite is **613 passed** and the rules file is
  **132 passed** (this session).
- The H1 diff was reviewed before it was accepted: the size, magic, version and
  regular-file checks now all run on the open descriptor, and the tag is still
  compared with `secrets.compare_digest` before decryption.

**Honest notes**

- The H1 test-first red run is not separately recorded in
  `PLAN_PROGRESS.md`; what is recorded is the commit content and the green
  archive, not a saved failing log.

### H2 — 0600 decrypted output and durable rename (commit `bf676b2`)

**What the AI was used for**

- Writing the H2 tests first (output modes under umask `000` and `077`,
  directory-fsync and directory-open fault injection, temp-file collision,
  write-failure preservation, CLI mode) and only then changing the library.
- Adding `_fsync_parent_directory` and the `0o600` mode to decrypted output.
- Running the mutation matrix in throwaway `/tmp` copies and drafting the
  decision entries.

**What the AI was not used for**

- No algorithm, vector, CI, `pyproject.toml` or rule-checker change.
- No push, tag, merge or rebase; all git writes were left to the human.
- No key material was read, printed or committed.

**Verification performed**

- Tests first, then implementation. The current H2 subset is **14 passed**, the
  rules file is **132 passed**, and the full suite is **613 passed** (all run
  this session).
- The mutation matrix was run per mutation in a fresh `/tmp` copy with the import
  path verified under `/tmp`: removing `0o600`, moving the directory fsync
  inside the write `try`, removing `O_EXCL`, removing the file fsync, deleting
  the directory fsync call, and replacing the random temp name were all caught.
  No survivor remained in the final audit.
- The human reviewed each diff, including the decision to delete the redundant
  `fchmod` block.

**What went wrong (and what was done about it)**

1. **An unapproved code edit.** During Phase C the assistant changed
   `cse242crypto/filetool.py` before the user had approved implementation. It
   was recorded as such in `PLAN_PROGRESS.md`, put under review, and not
   amplified with further code edits.
2. **A test failed for the wrong reason.** The first H2 test run failed with
   `NameError: name '_write_bytes' is not defined` in three decrypt-mode tests,
   because the test setup called a helper that did not exist. The assistant
   stopped, the three calls were corrected to `Path.write_bytes` without
   touching the library or any existing test, and the run was repeated. Only
   then did the failures show the intended behaviour: actual `0644` versus
   expected `0600`, plus the injected directory failures.
3. **A test that passed when it was expected to fail.** Removing the `fchmod`
   call left the mode tests green. Instead of deleting the test or hiding the
   result, the assistant investigated and found `os.open(..., 0o600)` already
   yields `0600` under any umask that only clears bits. The `fchmod` requirement
   was therefore redundant and was removed by user decision, with no new test.
4. **A wrongly suspected message bug from a non-verbatim paste.** A note claimed
   `_require_input_file` printed the label instead of the path. Checking
   `filetool.py` with `nl -ba` showed the message interpolates `{raw}` (the
   path). The earlier paste had shown `{what}` and was not verbatim. The item
   was closed with no code or documentation change, and the correction was
   appended to `PLAN_PROGRESS.md`.
5. **A session interruption inside the mutation audit.** The first audit stopped
   after the `fchmod` mutation (the next mutation was explicitly not run). The
   full matrix was later re-run from fresh `/tmp` copies, which is why the
   final audit, not the interrupted one, is the recorded evidence.

**Team follow-up**

Each member must be able to explain: why authentication and decryption must use
one snapshot and why `fstat` on the open descriptor replaces a pre-open
`getsize`; why buffering the whole container is the documented memory limit;
why decrypted plaintext is `0600` while container, signature and public key
still honor the umask; why a directory fsync belongs after the rename and
outside the write error handler; why a failed directory fsync affects only
post-crash durability; why `fchmod` was redundant; and why `O_EXCL` with a
random temp name matters.

## Optional desktop GUI (branch `gui`, 2026-12-11)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Checking the environment before writing code: `tkinter 8.6.18` imports and
  creates a root on the session display, `xvfb-run` is installed, and
  PyInstaller is **not** installed in `.venv` (a system `/usr/bin/pyinstaller`
  tied to the system Python exists but must not be used).
- Writing `tests/test_gui_controller.py` first, then `gui/controller.py`.
- Writing `tests/test_gui_ui.py` first, then `gui/app.py` and `gui/__main__.py`.
- `scripts/build_gui.sh`, `docs/GUI.md`, the README section and this entry.

**What the AI did not do**

- It did not edit anything under `cse242crypto/` or the existing tests. The GUI
  only calls `cse242crypto.filetool` through `cse242crypto.__main__.main`.
- It did not install PyInstaller, and it did not run a real PyInstaller build;
  only the "PyInstaller is missing" branch of the script was executed. This is
  stated in `docs/GUI.md` and in the final report rather than glossed over.
- It did not commit, push, tag or merge; commits are made by the team, one per
  step, with explicit paths.

**Process problems recorded honestly**

1. One G1 assertion guessed a library message it had not checked
   (`"exists" in stderr`); the real message is `refusing to overwrite`. The
   library was not changed — the new test was corrected, and the correction is
   in its own commit message.
2. Two G3 tests invoked a button twice while the first job was still running.
   Buttons are disabled while busy, so the second click is a no-op by design;
   the tests were fixed to finish the job first, not the UI.
3. The first version of the AST guard for `gui/app.py` rejected
   `from tkinter import filedialog, ttk`. The allow-list now names the
   standard-library modules explicitly.
4. The very first full-file UI run showed one 60 s timeout in the test that
   waits on the real worker thread. It did not recur in six later runs; it is
   recorded here rather than deleted from the log.
5. Tearing down a Tk root before its `StringVar`s made their destructors run
   against a dead interpreter and pytest printed an unraisable-exception
   warning. The fixture now destroys the apps and collects first.

**Team follow-up**

Every member should be able to explain: why the GUI cannot display a secret
(it only forwards argv and prints command output), why the worker thread only
touches a `queue.Queue`, why the `--force` checkbox exists, why the UI tests
re-run under `xvfb-run` instead of failing, and why a PyInstaller binary only
runs on the OS it was built on.
