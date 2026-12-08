# Decisions and Interpretations

This file records every place where the specification or AGENTS.md leaves a
choice, and the interpretation used by the implementation. It is updated in the
phase that introduces the relevant behaviour.

## Phase mapping and reordering

The course components are C1 (number theory), C2 (AES-128), C3 (CBC/CTR with
PKCS#7), C4 (SHA-256 and HMAC) and C5 (RSA). The approved plan ordered C3
before C4, but the project temporarily implemented C3 early:

- `phase-1` = C1
- `phase-2` = C2
- `phase-3` = C3 (implemented early; the tag was not moved)
- `phase-4` = C4 (SHA-256 and HMAC)

The tag names therefore record **chronological delivery order**, not the
plan's P3/P4 numbering. In particular, `phase-3` means "CBC, CTR and PKCS#7",
not "SHA-256 and HMAC". The existing `phase-3` tag is preserved unchanged.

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
`ast` and reports the rules recorded in the P1 hardening section below. P0
enforced the original core rules (forbidden reference imports, `pow`,
`math.gcd`, and flat 256-entry tables in `aes.py`/`gf256.py`); those rules were
extended, not relaxed, before P2.

Computed tables (for example a list comprehension, or `bytes(range(256))`) are
allowed: the S-box must be computed from the GF(2^8) inverse and affine map,
not copied. The checker enforces the explicit forbidden list, not an exhaustive
allowlist of every standard-library module; additional imports are reviewed
manually.

### Package layout

The package is `cse242crypto/` at the repository root, matching the required
layout. `tests/rules_checker.py` is test infrastructure and is not shipped as
part of the library API.

### License

The repository is MIT-licensed. This is a course project; the license is for
packaging clarity and does not replace the course's academic-integrity rules.

## P1 — Number theory (C1)

### `egcd`

The iterative extended Euclidean algorithm normalizes the gcd to be
non-negative. For zero and negative inputs the Bezout coefficients are not
unique, so tests check the defining identity ``g = a*x + b*y`` and the gcd
value, not a particular coefficient pair (except for the fixed positive
``egcd(240,46)`` vector).

### `modinv`

- ``m < 1`` raises ``ValueError``.
- ``gcd(a, m) != 1`` raises ``ValueError``.
- ``modinv(a, 1)`` returns 0, the only residue modulo 1.
- The result is always reduced to ``[0, m)``; negative ``a`` is accepted.

### `modexp`

- ``exp < 0`` or ``mod < 1`` raises ``ValueError``.
- ``mod == 1`` returns 0 (there is only one residue modulo 1).
- ``exp == 0`` with ``mod > 1`` returns 1, including ``base == 0``.
- A negative ``base`` is reduced modulo ``mod`` first.
- The implementation is square-and-multiply; the built-in ``pow`` is never
  called.

### Miller–Rabin and `gen_prime`

- ``rounds < 1`` raises ``ValueError``. This is an added validation choice;
  the required default is 40.
- ``n < 2``, even ``n`` and small composites are rejected before any random
  bases are drawn. Small primes up to 1000 are handled by trial division.
- Random bases use ``secrets.randbelow`` exactly as required; no ``random``
  module is imported.
- ``gen_prime(bits)`` requires ``bits >= 2``. It generates an odd candidate
  with the top two bits set, so the result has exactly ``bits`` bits and the
  product of two same-size generated primes has the requested RSA modulus
  size. The candidate must pass Miller–Rabin with the default 40 rounds.
- The test for ``gen_prime(2)`` and ``gen_prime(3)`` is deterministic because
  the only candidates are 3 and 7 respectively.

### `crt`

- Empty inputs, mismatched lengths, non-positive moduli, or moduli that are not
  pairwise coprime raise ``ValueError``.
- Negative residues are normalized into ``[0, modulus)``.
- A modulus of 1 is allowed; it contributes no constraint.
- The result is the unique solution in ``[0, product(moduli))``.

### Type handling

All public functions reject non-integers with ``TypeError``. ``bool`` is also
rejected even though it subclasses ``int``, to avoid silently treating
``True`` as 1 or as a bit count.

### P1 test sources

The fixed number-theory cases come from AGENTS.md §5 (elementary arithmetic,
Carmichael numbers, base-2 strong pseudoprimes, and the Mersenne primes
``2^61-1`` and ``2^127-1``). V2 cross-checks use Python's ``pow``/``math.gcd``
and pycryptodome's ``Crypto.Util.number.isPrime`` as references in tests only.

## P1 hardening — AST rule checker

The checker was extended before P2 so that the table rule and the "no reference
implementation" rule cannot be bypassed by simple disguises.

### Forbidden module roots

In addition to the original reference modules, the roots `Cryptodome`,
`_hashlib`, `_sha256`, `_md5`, `_blake2`, `_random`, `ssl`, `nacl`, `rsa`,
`ecdsa`, `pyaes`, `passlib`, `ctypes`, `subprocess`, `decimal`, `numpy`,
`cmath`, `fractions` and `operator` are forbidden. `operator` matters because
`operator.pow` would otherwise provide modular exponentiation; `ctypes` and
`subprocess` are reflection/process escape hatches.

### Exponentiation and code execution

- Any attribute named `__pow__` is reported, because `int.__pow__(a, e, m)` is
  the forbidden modular exponentiation even without the name `pow`.
- `eval`, `exec`, `compile`, their `builtins.*` forms, aliases and values are
  reported.
- A call to `__import__`, `builtins.__import__`, `importlib.__import__` or
  `importlib.import_module` is reported when its module argument is not a plain
  string constant. A constant forbidden module name is reported as before; a
  constant allowed name (for example `importlib.import_module("os")`) is
  allowed.

### Builtins lookups

Lookups of the forbidden builtins `pow`, `eval`, `exec`, `compile` and
`__import__` are reported through all of these forms:

- `getattr(builtins, "..." )` (including aliases and `__builtins__`);
- `__builtins__["..."]`;
- `vars(builtins)["..."]`;
- `builtins.__dict__["..."]`.

The same patterns applied to an ordinary object (for example
`getattr(obj, "pow")`) are not reported, because they do not reach the builtins
namespace.

### 256-entry table detection

The table rule now applies to **every module** in the package, not only
`aes.py`/`gf256.py`, so moving a table to `sbox.py` or `tables.py` does not
evade it. The checker counts the **leaf elements** of:

- flat and nested lists/tuples (for example 16×16 and 4×64);
- `+` concatenations of literal lists/tuples;
- dict values (including a dict value that is itself a 256-leaf list);
- 256-byte literals;
- `bytes.fromhex("...")` / `bytearray.fromhex("...")`, including hex strings
  built with `+` and `*`;
- `bytes(...)` / `bytearray(...)` around a comprehension over a literal
  `range(256)`, including `bytes([f(i) for i in range(256)])`.

A comprehension assigned directly (for example
`TABLE = [f(i) for i in range(256)]`) and `bytes(range(256))` are **allowed**
as computed tables. Only a statically countable table of exactly 256 leaves is
reported; 255 leaves is allowed. The checker is still a guard, not a sandbox:
exotic reflection beyond the listed patterns is not covered.

## P2 — AES-128 and GF(2^8) (C2)

### GF(2^8) input domain

`gf_mul(a, b)` and `gf_inv(a)` accept only Python integers in `[0, 255]`.
Non-integers and `bool` raise `TypeError`; out-of-range integers raise
`ValueError`. The field is the AES field GF(2^8) modulo
`x^8 + x^4 + x^3 + x + 1` (`0x11B`), as specified by FIPS 197 §4.2.

### `gf_inv` implementation

`gf_inv(0)` is defined as 0, matching the S-box construction. For nonzero `a`,
the inverse is computed as `a^254` by square-and-multiply using `gf_mul`. This
is mathematically valid because the multiplicative group has order 255, and it
avoids `pow`. The tests also compare every inverse against an independent
brute-force reference.

### S-box representation and computation

- The forward S-box is computed once at import time from `gf_inv` and the
  FIPS 197 §5.1.1 affine transform.
- The inverse S-box is built by inverting the computed forward table.
- Both are stored as **Python lists**, not `bytes`. This is deliberate: the
  hardening rule treats `bytes([f(i) for i in range(256)])` as a disguised
  literal table, while a list comprehension is the approved "computed table"
  form.
- The FIPS 197 Figure 7 S-box is embedded **only in `tests/test_aes.py`** to
  check the computed table; it never appears in the library.

### AES state layout

The state is column-major, exactly as FIPS 197 §3.4: byte `i` of the input maps
to row `i % 4`, column `i // 4`. `MixColumns` uses the circulant matrix
`[2 3 1 1]`; `InvMixColumns` uses `[14 11 13 9]`.

### Key expansion

`expand_key` returns exactly 11 round keys of 16 bytes. The 44 schedule words
are built with RotWord, SubWord and `XOR` against the word four positions back.
The ten Rcon values are generated by repeated GF(2^8) doubling rather than
typed as a table. `expand_key` validates that the input key is exactly 16 bytes.

### Encrypt/decrypt structure

`encrypt_block` performs the initial `AddRoundKey`, nine full rounds, and a
final round without `MixColumns`. `decrypt_block` applies the inverse
transformations in reverse order, starting from round key 10. The implementation
is deliberately the straightforward inverse cipher rather than the equivalent
inverse cipher, for readability.

### Accepted input types

All AES public functions accept `bytes`, `bytearray` and `memoryview`, convert
to `bytes`, and return `bytes`. The input object is never mutated. Non
bytes-like values raise `TypeError`; a block or key whose length is not 16
bytes raises `ValueError`.

### P2 test sources

- FIPS 197 Appendix B: the AES-128 cipher example.
- FIPS 197 Appendix C.1: the AES-128 cipher example.
- FIPS 197 Appendix A.1: the full 11-round-key schedule (the required last
  round key is `d014f9a8 c9ee2589 e13f0cc8 b6630ca6`; the intermediate round
  keys were re-verified against an independent key-expansion calculation).
- FIPS 197 §4.2.1: the `{57}·{83} = {c1}` and `{57}·{13} = {fe}` field
  examples.
- FIPS 197 Figure 7: the S-box, used only in the test file.

V2 cross-checks use pycryptodome AES-ECB in tests only. The FIPS 197 cipher
vectors already exercise the intermediate SubBytes, ShiftRows, MixColumns and
AddRoundKey steps end-to-end, so no separately transcribed intermediate-round
values are needed.

## P3 — CBC, CTR and PKCS#7 (C3)

### Scope and API

P3 implements exactly the C3 API from AGENTS.md:

- `pkcs7_pad(data, block=16) -> bytes`
- `pkcs7_unpad(data, block=16) -> bytes`
- `cbc_encrypt(key, iv, plaintext) -> bytes`
- `cbc_decrypt(key, iv, ciphertext) -> bytes`
- `ctr_crypt(key, nonce8, data) -> bytes`

Two internal helpers exist only to test the official no-padding vectors and the
full-width CTR counter: `_cbc_raw_encrypt`, `_cbc_raw_decrypt` and
`_ctr_xcrypt`. They are not part of the public API.

### PKCS#7 block size

`block` must be an `int` in `[1, 255]`. The upper bound is 255 because RFC 5652
padding uses a single padding byte, so a block size of 256 cannot be encoded.
`bool` is rejected even though it subclasses `int`. Non-integers raise
`TypeError`; out-of-range values raise `ValueError`.

### Padding always adds at least one byte

`pkcs7_pad` computes
`padding_length = block - (len(data) % block)` and appends that many copies of
the value. This means a 16-byte input with the default block size becomes 32
bytes, and an empty input becomes one full block of `0x10`. Always padding is
what makes `pkcs7_unpad` unambiguous for block-aligned inputs.

### Padding validation

`pkcs7_unpad` raises `ValueError` unless all of the following hold:

- the input is non-empty;
- the input length is a multiple of `block`;
- the final byte is in `1..block`;
- every one of the final `padding_length` bytes equals `padding_length`.

The validation is not constant-time. The course-level CBC API does not attempt
to hide padding validity, so it must not be exposed as a network padding
oracle. The final file tool is encrypt-then-MAC and verifies the tag before
calling CBC decryption, which shields this API in that context.

### CBC construction

`cbc_encrypt` always applies PKCS#7 padding, then runs the raw chain
`C_i = E(P_i xor C_{i-1})` with `C_0 = IV`. `cbc_decrypt` requires a non-empty
ciphertext whose length is a multiple of 16, decrypts the raw chain, and then
validates the padding. The public functions validate that the key and IV are
exactly 16 bytes.

A wrong key or a tampered ciphertext usually causes `pkcs7_unpad` to raise
`ValueError`; with probability roughly `1/256` the padding is accidentally
valid and garbage plaintext is returned. This is inherent to unauthenticated
CBC and is recorded here rather than hidden. The V4 test accepts either
outcome but requires that the original plaintext is never returned.

The internal `_cbc_raw_*` helpers accept empty input (`b""`) but otherwise
require a multiple of 16 bytes, so the SP 800-38A F.2 vectors can be checked
without padding.

### CTR construction and counter overflow

`ctr_crypt` builds the initial counter block as `nonce8 || 0^8` and increments
the low 64 bits big-endian for each keystream block. Encryption and decryption
are the same XOR operation, and the final partial block is handled by XORing
only the required keystream prefix. Empty input returns `b""`.

The internal `_ctr_xcrypt(key, counter_block16, data)` increments a full 128-bit
big-endian counter and is the helper used for the SP 800-38A F.5 vector, whose
initial counter block is 16 bytes. It raises `ValueError` if another block
would require a counter value beyond `2**128 - 1`.

`ctr_crypt` also contains a defensive guard rejecting more than `2**64`
blocks. That condition is unreachable with a real in-memory `bytes` object, but
it documents the 64-bit counter limit. The internal helper supplies a testable
128-bit overflow path.

### Accepted input types

All public functions accept `bytes`, `bytearray` and `memoryview`, convert to
`bytes`, and return `bytes`. The input object is never mutated. Non bytes-like
values raise `TypeError`; wrong key/IV/nonce lengths and invalid ciphertext
lengths raise `ValueError`.

### P3 test sources

- NIST SP 800-38A Appendix F.2.1/F.2.2: CBC-AES128 encrypt/decrypt, four
  blocks, no padding.
- NIST SP 800-38A Appendix F.5.1/F.5.2: CTR-AES128 encrypt/decrypt, four
  blocks, 16-byte initial counter block.
- RFC 5652 Section 6.3: PKCS#7 padding definition. The empty, 3-byte and
  16-byte examples in `tests/vectors.py` are derived directly from that
  definition, not presented as published NIST vectors.

The SP 800-38A CBC/CTR values were independently checked with pycryptodome and
with a separate ECB-based CBC chain before being committed. V2 cross-checks use
pycryptodome (CBC + padding) and `cryptography` (CTR) in tests only; the
reference libraries never appear in the package.

## P3 (plan) / Phase 4 — SHA-256 and HMAC-SHA256 (C4)

### Scope and API

This phase implements exactly:

- `sha256(data) -> bytes` (32 bytes)
- `hmac_sha256(key, message) -> bytes` (32 bytes)
- the incremental `SHA256` class with `update(data)` and `digest()`
- the incremental `HMAC` class with `update(message)` and `digest()`

No RSA or file-tool behaviour is added in this phase.

### SHA-256 constants

The 64 round constants `K` and the eight initial hash words `H(0)` are the
standard constants published in FIPS 180-4 Sections 4.2.2 and 5.3.3. They are
hard-coded as a 64-entry tuple and an 8-entry tuple and cited in the module
docstring. This is the option AGENTS.md explicitly allows ("else hard-code from
FIPS 180-4 and cite it"). They are not forbidden 256-entry tables, and they are
not answers to test cases.

### SHA-256 word order and padding

All words are 32 bits and all byte-to-word conversions are big-endian, as
specified by FIPS 180-4 Section 3.1. Padding follows Section 5.1.1: append
`0x80`, then zero bytes until the length is 56 modulo 64, then the message bit
length as a 64-bit big-endian integer. The bit length is reduced modulo `2**64`
because the standard defines a 64-bit length field. Inputs whose length is
already a multiple of 64 therefore receive a full extra padding block.

### Incremental `SHA256` semantics

- The object stores an eight-word state, an unprocessed `bytearray` buffer and
  the total message length.
- `update` processes complete 64-byte blocks immediately and keeps the tail.
- `digest` copies the state and the buffered tail, applies padding to the copy,
  and returns 32 bytes. It does **not** consume or mutate the object, so
  repeated `digest()` calls agree and `update()` may continue afterwards.
- `sha256(data)` is a thin wrapper around `SHA256()`.

This matches the usual behaviour of incremental hash objects and is what the
file tool needs in order to hash a file in chunks.

### HMAC construction

`HMAC` follows RFC 2104 Section 2:

- a key longer than the 64-byte block size is replaced by `sha256(key)`;
- the key is zero-padded to 64 bytes;
- `ipad = 0x36` and `opad = 0x5c`;
- the tag is `H((K' xor opad) || H((K' xor ipad) || message))`.

The inner hasher is incremental. `digest()` recomputes the outer hash from the
stored opad key and the inner digest, so it is non-destructive and `update()`
may continue after a digest. Empty keys, empty messages and keys of exactly
64 or 65 bytes are covered by tests.

### Input types and errors

Both modules accept `bytes`, `bytearray` and `memoryview`, convert to `bytes`,
and never mutate the input. Other values raise `TypeError` with a clear
message. There is no length restriction on messages or HMAC keys.

### Constant-time comparison

A constant-time tag comparison helper is **not** added to `mac.py` in this
phase because there is no public verification function in the C4 API. The file
tool phase will add and use it before decrypting an encrypt-then-MAC
container, as required by AGENTS.md. It must not be replaced by `==` on secret
tags.

### V3 interpretation for a hash

A hash has no inverse, so the V3 "round trip" requirement cannot mean
`decrypt(encrypt(x)) == x`. For C4, V3 instead verifies that:

- incrementally updated hashers and MACs agree with the one-shot functions;
- `digest()` is idempotent and does not consume state;
- `update()` after `digest()` continues from the same state.

### P3/C4 test sources

- FIPS 180-4 Appendix B, Example 1: SHA-256 of `"abc"`.
- FIPS 180-4 Appendix B, Example 2: SHA-256 of the 112-byte two-block message.
- The FIPS/NIST SHA-256 example set: empty message, the 56-byte message and
  1,000,000 repetitions of `a`.
- RFC 4231 Section 4, test cases 1, 2, 3, 4, 6 and 7 (SHA-256 column), which
  include keys longer than the 64-byte block size.

Every expected value was re-derived with `hashlib.sha256` and `hmac` before the
vectors were committed. V2 cross-checks 1000 random SHA-256 messages and 1000
random HMAC key/message pairs against those libraries in tests only.

## Planned decisions carried from the approved plan

These are recorded now so later phases do not silently re-litigate them.

### Modes API vs. official vectors

Implemented in P3, as recorded in the P3 section above.

- The public `ctr_crypt(key, nonce8, data)` API uses an 8-byte nonce followed by
  a 64-bit big-endian counter starting at zero.
- SP 800-38A's CTR examples use a full 16-byte initial counter block. The
  internal `_ctr_xcrypt(key, counter_block16, data)` helper with a full 128-bit
  big-endian increment is used by `ctr_crypt` and by the official-vector test.
- SP 800-38A's CBC examples have no padding. The internal `_cbc_raw_*` helpers
  are used for those vectors; the public CBC API always applies PKCS#7 padding.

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
