# cse242crypto

A from-scratch cryptography library for the CSE242 course project. The goal is
to implement AES-128, CBC/CTR modes, SHA-256, HMAC-SHA256 and RSA directly from
the official standards, with no cryptographic library used inside the package.

**Status:** Phase 5 — number theory (C1), AES-128 with GF(2^8) (C2), CBC/CTR
with PKCS#7 padding (C3), SHA-256 with HMAC-SHA256 (C4), and RSA with
PKCS#1 v1.5 signatures (C5) implemented and tested. The file tool is added
in the final phase.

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
