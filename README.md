# cse242crypto

A from-scratch cryptography library for the CSE242 course project. The goal is
to implement AES-128, CBC/CTR modes, SHA-256, HMAC-SHA256 and RSA directly from
the official standards, with no cryptographic library used inside the package.

**Status:** Phase 6 — all six parts implemented and tested: number theory (C1),
AES-128 with GF(2^8) (C2), CBC/CTR with PKCS#7 (C3), SHA-256 with HMAC-SHA256
(C4), RSA with PKCS#1 v1.5 signatures (C5), and the file tool (C6).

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

## Repository layout

```text
cse242crypto/   library package (modules added phase by phase)
tests/          pytest tests, official vectors and the rule checker
bench/          performance comparison (later phase)
docs/           decisions, AI usage log, test results, explainers
report/         8–10 page project report (later phase)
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
