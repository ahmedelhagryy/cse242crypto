# Decisions and Interpretations

This file records every place where the specification or AGENTS.md leaves a
choice, and the interpretation used by the implementation. It is updated in the
phase that introduces the relevant behaviour.

## P0 — Repository and tooling

### Scope of P0

P0 contains only repository scaffolding, packaging, CI, the AST rule checker,
the test-vector registry skeleton, and documentation placeholders. No
cryptographic algorithm is implemented in P0.

### Python version and dependencies

- The library targets **Python 3.10+**; CI runs 3.10, 3.11 and 3.12.
- The local development interpreter is Python 3.14.10. Code must therefore stay
  compatible with 3.10 (no 3.11+-only syntax or standard-library modules in the
  package).
- Reference libraries (`pytest`, `pycryptodome`, `cryptography`, `matplotlib`)
  are development extras only. They are never imported inside
  `cse242crypto/`.

### Rule-checker interpretation

`tests/test_rules.py` parses every `*.py` file below `cse242crypto/` with
`ast` and reports:

- any import whose top-level module is `hashlib`, `hmac`, `cryptography`,
  `Crypto`, `random`, `math`, `sympy` or `gmpy2`;
- any reference to `pow` (direct call, value, alias, `builtins.pow`, or a
  dynamic `__import__`/`importlib.import_module` of a forbidden module);
- any reference to `math.gcd`;
- a literal 256-entry list, tuple or bytes object in `aes.py` or `gf256.py`.

Computed 256-entry tables (for example a list comprehension) are allowed: the
S-box must be computed from the GF(2^8) inverse and affine map, not copied.
The checker enforces the explicit forbidden list above, not an exhaustive
allowlist of every standard-library module; additional imports are reviewed
manually.

### Package layout

The package is `cse242crypto/` at the repository root, matching the required
layout. `tests/rules_checker.py` is test infrastructure and is not shipped as
part of the library API.

### License

The repository is MIT-licensed. This is a course project; the license is for
packaging clarity and does not replace the course's academic-integrity rules.

## Planned decisions carried from the approved plan

These are recorded now so later phases do not silently re-litigate them.

### Modes API vs. official vectors

- The public `ctr_crypt(key, nonce8, data)` API uses an 8-byte nonce followed by
  a 64-bit big-endian counter starting at zero.
- SP 800-38A's CTR examples use a full 16-byte initial counter block. An
  internal `_ctr_xcrypt(key, counter_block16, data)` helper with a full 128-bit
  big-endian increment will be used by `ctr_crypt` and by the official-vector
  test.
- SP 800-38A's CBC examples have no padding. An internal `_cbc_raw` helper will
  be used for those vectors; the public CBC API always applies PKCS#7 padding.

### RSA key representation

`public = (n, e)` and `private = (n, d, p, q, dp, dq, qinv)` are NamedTuples so
that both attribute access and plain tuple unpacking work.

### RSA private exponent is not unique

Key generation uses

```text
d = modinv(e, lcm(p - 1, q - 1))
```

which is the Carmichael (`lambda(n)`) form used by RFC 8017 and AGENTS.md. The
textbook example `p=61, q=53, e=17` has `lcm(60,52)=780`, so our generated
private exponent is **413**, not 2753. Both 2753 and 413 are valid because
`2753 ≡ 413 (mod 780)` and both decrypt `2790` back to `65`. Tests therefore
use `d=2753` only as a *given input* when checking CRT decryption, and check the
defining property `e * d ≡ 1 (mod lcm(p-1,q-1))` for generated keys. They never
assert that generated `d` equals 2753.

### File-tool container and `all` command

- The encrypted file format is encrypt-then-MAC:
  `magic "CSE2" | version | IV(16) | ciphertext | HMAC-SHA256(tag)`.
- The tag covers `magic||version||IV||ciphertext` and is verified before
  decryption.
- `hmac FILE` computes HMAC-SHA256 of the file contents; the container tag is
  over the ciphertext.
- `all FILE` will use keys from `./keys` by default (created by
  `keygen --out keys`), with an optional `--keys DIR`; outputs default to
  `./out` unless `-o` is given.

### Test-vector sources

Official vectors are stored in `tests/vectors.py` with a stable ID and the
document/section that defines them. Sources are re-verified against the
official PDF/RFC and cross-checked with a reference library before being used.
The generated `docs/TEST_RESULTS.md` will list each vector, source and result.
