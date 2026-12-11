# cse242crypto

A from-scratch cryptography library for the CSE242 course project. The goal is
to implement AES-128, CBC/CTR modes, SHA-256, HMAC-SHA256 and RSA directly from
the official standards, with no cryptographic library used inside the package.

**Status:** Phase 7 — all six components are implemented and tested: number
theory (C1), AES-128 with GF(2^8) (C2), CBC/CTR with PKCS#7 (C3), SHA-256 with
HMAC-SHA256 (C4), RSA with PKCS#1 v1.5 signatures (C5), and the file tool (C6).
The P7 documentation, benchmark suite and final report are complete.

## Team

| Name | ID | Modules written / can explain |
|---|---|---|
| Ahmed Ali Saleh Elhagry | 23102246 | TO BE FILLED BY THE TEAM |
| Mohamed Alaa Fathy | 23100830 | TO BE FILLED BY THE TEAM |
| Ahmed Abdelsalam Soliman | 23100757 | TO BE FILLED BY THE TEAM |
| Youssef Barakat Moustafa | 23101613 | TO BE FILLED BY THE TEAM |
| Mahmoud Hossam Fath | 23101597 | TO BE FILLED BY THE TEAM |

The repository has one git author, so version-control history is not evidence
of individual contribution. The team must fill the last column truthfully
before submission.

**Documentation**

- [Test results](docs/TEST_RESULTS.md) — every test with its outcome, the
  official vectors and their sources, and the CI placeholder.
- [Final report](docs/REPORT.md) — design, implementation, testing,
  benchmarks and security discussion. The submitted PDF is exported from the
  same source and stored next to it as `docs/REPORT.pdf`.
- Oral-exam walkthroughs: [number theory](docs/EXPLAIN_numtheory.md),
  [GF(2^8)](docs/EXPLAIN_gf256.md), [AES](docs/EXPLAIN_aes.md),
  [modes](docs/EXPLAIN_modes.md), [SHA-256](docs/EXPLAIN_sha256.md),
  [HMAC](docs/EXPLAIN_mac.md), [RSA](docs/EXPLAIN_rsa.md),
  [file tool](docs/EXPLAIN_filetool.md).
- [Design decisions](docs/DECISIONS.md) and
  [AI usage log](docs/AI_USAGE.md).

**Phase numbering note:** C3 was delivered early and is tagged `phase-3`; the
plan's C4 (SHA-256/HMAC) is tagged `phase-4`. Tag numbers record chronological
delivery order, not the plan's P3/P4 numbering. See `docs/DECISIONS.md`.

## Requirements

- Python 3.10 or newer
- Development-only reference tools: `pytest`, `pycryptodome`, `cryptography`,
  `matplotlib`

## Setup

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
```

## Run the tests

```bash
python -m pytest -q
python -m pytest -q tests/test_rules.py
```

`tests/test_rules.py` parses every file under `cse242crypto/` with `ast` and
fails on forbidden imports, the built-in `pow`/`__pow__`, `math.gcd`,
`eval`/`exec`/`compile`, unsafe dynamic imports, forbidden builtins lookups, or
a literal 256-entry table (flat, nested, concatenated or otherwise disguised)
in any module.

## Regenerate the test results

```bash
python scripts/gen_test_results.py
```

This runs the full suite, parses the JUnit XML and rewrites
`docs/TEST_RESULTS.md` from the real run. CI status is not generated locally:
use the GitHub Actions run for the commit under test.

## Run the benchmarks

```bash
python bench/bench.py
python bench/bench.py --csv /tmp/cse242-bench.csv
python bench/bench.py --csv docs/benchmark.csv --charts docs
python bench/bench.py --quick          # 1 KiB smoke test, a few seconds
```

The script measures the project API and, on the same inputs, the reference
implementations (`hashlib`, the standard-library `hmac`, pycryptodome AES and
RSA, and the built-in `pow` for modular exponentiation), so the comparison is
measured rather than asserted. It reports SHA-256, HMAC-SHA256, AES-CBC
encryption/decryption, RSA key generation/signing/verification, modular
exponentiation and file-tool timings for 1 KiB, 64 KiB and 256 KiB inputs, with
the environment, repetition count and warm-up policy.

`--csv PATH` writes one row per measurement (with an `implementation` column);
`--charts DIR` writes `benchmark_throughput.png` and `benchmark_rsa.png` when
matplotlib is available, and skips them with a message otherwise. The committed
results are `docs/benchmark.csv`, `docs/benchmark_throughput.png`,
`docs/benchmark_rsa.png` and the summary tables in
[docs/REPORT.md](docs/REPORT.md).

## File tool usage

The tool is the package entry point:

```bash
python -m cse242crypto <command> [options]
```

All examples assume the package is installed (`pip install -e .`) or that the
repository root is on `PYTHONPATH`.

### 1. Generate keys

```bash
python -m cse242crypto keygen --out keys
```

This writes `keys/aes.key` (16-byte AES key, hex), `keys/mac.key` (32-byte
HMAC key, hex), `keys/rsa_private.key` and `keys/rsa_public.key` (RSA,
2048-bit by default; `--bits N` overrides). The three secret files are created
with mode `0600`. Existing keys are not overwritten unless you pass `--force`.

### 2. Encrypt and decrypt

```bash
python -m cse242crypto encrypt report.pdf --keys keys
python -m cse242crypto decrypt report.pdf.enc --keys keys
```

`encrypt` defaults to `report.pdf.enc`; `decrypt` defaults to
`report.pdf.dec` (it never writes back to the original name). Both accept
`-o OUT` and `--force`. You can also pass the two keys explicitly:

```bash
python -m cse242crypto encrypt report.pdf \
    --key keys/aes.key --mackey keys/mac.key -o report.enc
```

The output is an encrypt-then-MAC container:

```text
"CSE2" | version 1 | IV (16) | AES-128-CBC ciphertext | HMAC-SHA256 tag (32)
```

The tag covers the header and ciphertext and is checked **before** any
decryption. A wrong key or corrupted container prints `error: ...` and creates
no output file.

### 3. Hash, HMAC, sign and verify

```bash
python -m cse242crypto hash report.pdf
python -m cse242crypto hmac report.pdf --mackey keys/mac.key
python -m cse242crypto sign report.pdf --priv keys/rsa_private.key
python -m cse242crypto verify report.pdf report.pdf.sig --pub keys/rsa_public.key
```

`hash`/`hmac` print hex digests. `sign` writes `report.pdf.sig`: the file's
32-byte SHA-256 digest signed with RSASSA-PKCS1-v1_5, so the signature is `k`
bytes (256 for a 2048-bit key). `verify` prints `VALID` and
exits 0, or `INVALID` and exits 1. Files are read in 64 KiB chunks.

### 4. One-shot `all`

```bash
python -m cse242crypto all report.pdf --keys keys
```

Prints the file size, SHA-256, HMAC, the output paths and the signature
self-check, and writes `report.pdf.enc` plus `report.pdf.sig`.

### 5. Interactive mode

```bash
python -m cse242crypto
```

Prompts `File name to protect:` and runs `all` with `./keys`. If `./keys`
does not exist it asks before generating a new key set; it never generates
keys silently.

### Limits and notes

- CBC loads the whole file into memory (peak ≈ 3× file size); hashing, HMAC,
  signing and tag verification stream in 64 KiB chunks.
- Pure-Python AES runs at roughly 0.04 MB/s on the development machine, so
  large files are slow. This is a course tool, not a production encryptor.
- The container protects the file contents and integrity, not its name or
  metadata. Keys are separate files; there is no keystore or password KDF.
- Exit codes: `0` success, `1` user error or `INVALID` signature, `2` argparse
  usage error, `130` Ctrl+C. User errors are printed as `error: ...` without a
  traceback.

## Desktop GUI (optional)

A tkinter front end for the same commands, with file pickers, a busy indicator
and a CLI tab:

```bash
python -m gui
```

It calls the existing file tool and implements no cryptography of its own; it
never displays key bytes and never overwrites without the `--force` checkbox.
See [docs/GUI.md](docs/GUI.md) for the tab-by-tab mapping, the threading rules,
headless test instructions and the optional PyInstaller build
(`scripts/build_gui.sh`).

## Repository layout

```text
cse242crypto/   library package (modules added phase by phase)
tests/          pytest tests, official vectors and the rule checker
bench/          reproducible benchmarks (bench.py)
scripts/        test-results generator (gen_test_results.py) and GUI build script
gui/            optional tkinter front end (gui/controller.py, gui/app.py)
docs/           decisions, AI usage log, test results, report, GUI and explainers
```

## Standards and references

- FIPS 197 — AES
- NIST SP 800-38A — block-cipher modes of operation
- FIPS 180-4 — SHA-256
- RFC 2104 / RFC 4231 — HMAC and its test vectors
- RFC 8017 — RSA and PKCS#1 v1.5 signatures

Test vectors are stored with their official source in `tests/vectors.py`.
Vectors are never edited to make a test pass.

## License

MIT — see `LICENSE`.
