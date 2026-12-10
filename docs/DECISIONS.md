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

## P5 — RSA (C5)

### Scope and API

This phase implements:

- `generate_keypair(bits=2048, e=65537) -> (public, private)`
- `encrypt(m, public) -> int` and `decrypt(c, private) -> int`
- `sign(message, private) -> bytes` and
  `verify(message, signature, public) -> bool`
- `sign_digest(digest32, private) -> bytes` and
  `verify_digest(digest32, signature, public) -> bool`

`public` is the `PublicKey(n, e)` named tuple and `private` is
`PrivateKey(n, d, p, q, dp, dq, qinv)`, as planned in the earlier RSA key
representation decision. Both are tuples, so plain unpacking works, and the
consuming functions accept any two/seven-component iterable of ints.

`sign_digest` and `verify_digest` are a deliberate change to the earlier
agreement that the file tool would handle streamed digests later. The P6 file
tool hashes a file incrementally and must sign the resulting 32-byte digest
without reading or hashing the file again. Keeping the EMSA encoding in
`rsa.py` avoids duplicating it in the file tool; `sign(message, private)` is
exactly `sign_digest(sha256(message), private)`.

### Key generation

- `bits` must be an int (bool rejected) and at least **512**. The minimum is a
  project choice: EMSA-PKCS1-v1_5 with SHA-256 needs a modulus of at least
  496 bits, and 512 is the smallest conventional RSA test size. Production
  keys must be 2048 bits or larger.
- The split is `p_bits = bits // 2` and `q_bits = bits - p_bits`. For odd
  `bits`, `q` gets the extra bit. `gen_prime` sets the top two bits of each
  prime, so `p*q` has exactly `bits` bits; the bit-length check is retained as
  defense in depth.
- `e` must be an odd int at least 3 and smaller than `1 << (bits - 1)` (the
  lower bound on `n`). The bound is written with a shift, not `**`.
- One attempt is one `(p, q)` pair. `p == q`, `gcd(e, p-1) != 1`,
  `gcd(e, q-1) != 1`, or a wrong modulus bit length rejects the attempt.
  After `MAX_KEYGEN_ATTEMPTS = 100` failures, `generate_keypair` raises
  `RuntimeError("could not generate a valid RSA key")` rather than looping
  forever.
- `d = modinv(e, lcm(p-1, q-1))`; the lcm is computed with the project's
  `egcd`. `dp = d mod (p-1)`, `dq = d mod (q-1)` and `qinv = modinv(q, p)`.
- As recorded earlier, `d` is not unique. The textbook input `d=2753` and the
  lambda-form `d=413` both decrypt correctly; generated keys always use the
  lambda form and are never asserted to equal 2753.

### Raw RSA, CRT and fault checks

`encrypt` validates the public key and requires `0 <= m < n`; `decrypt`
validates the private key and requires `0 <= c < n`. Decryption (and signing)
use Garner's formula:

```text
m1 = c**dp mod p
m2 = c**dq mod q
h  = qinv*(m1 - m2) mod p
m  = m2 + h*q
```

This is roughly a factor of two to four faster than one exponentiation with
`d` at the sizes used here.

There is **no CRT fault check**. A check would recompute `s**e mod n` and
compare, but the private tuple does not contain `e`; adding `e` would change
the agreed key representation. A faulty CRT computation therefore produces a
wrong result. In a real implementation, signatures should be verified with
the public key immediately after signing, or the key representation should be
extended to include `e`. Fault attacks on CRT are the reason this is
documented rather than silently ignored.

Raw RSA is textbook RSA: deterministic, unpadded and multiplicative. It must
not be used for confidentiality. The course requires the raw API; the file
tool uses AES-CBC for encryption and PKCS#1 v1.5 only for signatures.

### EMSA-PKCS1-v1_5 (RFC 8017 Section 9.2)

- `DigestInfo` is the DER encoding of the SHA-256 `AlgorithmIdentifier`
  (`id-sha256` with NULL parameters) followed by an OCTET STRING. The 19-byte
  prefix is `3031300d060960864801650304020105000420`, and
  `tLen = 19 + 32 = 51`.
- `EM = 0x00 || 0x01 || 0xFF...FF || 0x00 || DigestInfo || digest`, with
  `k >= tLen + 11 = 62` bytes. At the boundary, `k = 62` uses exactly the
  mandatory 8 padding bytes; `k = 61` raises `ValueError`.
- Signatures are exactly `k` bytes; `to_bytes(k, "big")` preserves leading
  zero bytes. A test searches for a signature whose first byte is zero and
  confirms that it still has length `k` and verifies.
- Verification rebuilds the whole canonical `EM` and compares all `k` bytes
  in constant time. It never parses the recovered encoding, so a
  non-canonical encoding (for example an extra `0x00` before `T`) is
  rejected.
- The comparison helper was private to `rsa.py` in P5. It has since been
  replaced by `secrets.compare_digest` in the approved P6 pre-step (see
  below), so there is no private helper left for the file tool to import.
  `mac.py` has no comparison helper either; the file tool's tag check will use
  `secrets.compare_digest` directly.

### Verification error semantics

`verify_digest` distinguishes caller errors from bad signatures:

- a non-bytes-like signature raises `TypeError`;
- a digest whose length is not 32 bytes raises `ValueError`;
- a bad signature — wrong byte length, all-zero, `s >= n`, invalid or
  non-canonical `EM` — returns `False` and never raises;
- a modulus too small to hold a SHA-256 DigestInfo (`k < 62`) returns
  `False`.

`verify` hashes the message first, so a non-bytes-like message raises
`TypeError` from the SHA-256 module.

### Key validation

Public keys are exactly two ints with `n >= 2` and `e >= 3`; the consumer
path does not require `e` to be odd, although key generation does.

Private keys are checked structurally: seven ints, `p, q >= 2`, `p != q`,
`n == p*q`, `d >= 1`, `dp == d mod (p-1)`, `dq == d mod (q-1)` and
`(qinv*q) mod p == 1`. There is no primality test and no `e` check, for the
reason given above. A malformed key therefore fails fast with
`TypeError`/`ValueError` instead of producing a mysterious wrong result.

### PKCS#1 v1.5 caveats and side channels

- PKCS#1 v1.5 signatures are deterministic and have a long history of
  Bleichenbacher-style forgery attacks when verifiers parse the encoding
  loosely. This implementation avoids parsing by rebuilding and comparing.
- RSA-PSS (RFC 8017 Section 8.1) is the modern randomized alternative; it is
  not part of the required API.
- The modular exponentiation is pure Python and not constant-time. Signing
  and CRT decryption can leak timing information. This is a course library,
  not a hardened implementation.
- Key generation relies on 40 rounds of Miller–Rabin and `secrets` in
  `numtheory.py`.

### P5 test sources and cross-checks

- RFC 8017 Section 9.2 and Appendix B.1: DigestInfo/EMSA-PKCS1-v1_5 layout.
- RFC 8017 Section 8.2: RSASSA-PKCS1-v1_5.
- The textbook example `p=61, q=53, e=17, d=2753, m=65 -> c=2790`, from
  AGENTS.md Section 5.
- RFC 8017 publishes no fixed SHA-256 PKCS#1 v1.5 signature vector, so V2
  uses a deterministic cross-check: our signature bytes equal pycryptodome's
  `pkcs1_15` signature, pycryptodome verifies ours, and ours verifies
  pycryptodome's. The reference key is built with
  `RSA.construct((n, e, d, p, q))` from our parameters, and the test asserts
  that the reference-derived `dp`, `dq` and `invq` equal ours. Note that
  pycryptodome's `u`/`invp` is `p**-1 mod q`, the opposite orientation from
  PKCS#1 `qInv`; the tests compare `invq`, not `u`.
- The 1000-message V2 loop and the V3 0..1000-byte loops use a cached
  512-bit key. One 2048-bit key and a small set of messages are marked
  `@pytest.mark.slow`. The 512-bit keys are test keys only and are not
  secure.
- The 496-bit and 488-bit boundary keys cannot come from
  `generate_keypair` (minimum 512); the tests build them directly from
  `gen_prime` and assert the exact `n.bit_length()` and `k` before using
  them.
- Mutation testing (documented in `docs/AI_USAGE.md`) confirms the tests
  detect a swapped CRT recombination, a wrong padding length, a corrupted
  DigestInfo byte, a wrong `dp`, and removal of the `p == q` rejection.

## P6 pre-step — approved cross-phase hardening of `rsa.py`

This patch was approved before P6 feature work. It is recorded under P6
because P5 is complete and tagged; **the `phase-5` tag was not moved**. Scope:
`cse242crypto/rsa.py` and `tests/test_rsa.py`, plus the documentation updates
in this file, `docs/AI_USAGE.md` and `docs/EXPLAIN_rsa.md`. No `_util.py` was
created.

### Item 1 — `secrets.compare_digest`

- The hand-written `_constant_time_equal` loop is deleted. Verification now
  ends with `secrets.compare_digest(recovered, expected)`.
- `secrets` is an allowed import (AGENTS.md Section 1), and the AST rules
  checker already permits it: `secrets` is absent from `FORBIDDEN_MODULES` in
  `tests/rules_checker.py`, and `tests/test_rules.py` asserts that
  `import secrets` yields no violation. No checker change was needed.
- A spy test patches `secrets.compare_digest` and asserts one call for a valid
  signature and one for a forged signature, so the comparison cannot silently
  revert to `==`.
- Audit of the other modules (report only, unchanged):
  - `mac.py` has no byte-content comparison and no tag-check function. The
    file tool will need `secrets.compare_digest` for its encrypt-then-MAC tag
    check.
  - `modes.py` compares PKCS#7 padding with
    `payload[-n:] != bytes([n]) * n`. That is a C-level `bytes` comparison
    that short-circuits, but padding bytes are not a keyed secret and the
    real CBC padding-oracle issue is architectural. Left unchanged and listed
    as an optional hygiene follow-up.

### Item 2 — `p != q` coverage

- The repeated-value keygen test is kept and documented as the mutation-5
  guard: a fake `gen_prime` returns one constant, so `p == q` rejects every
  attempt and the 100-attempt limit becomes observable.
- A new property test generates five 512-bit keys and asserts `p != q`.
- Honesty note: two independently drawn 256-bit primes are essentially never
  equal, so that property test will almost never fail. It is a sanity check,
  not the regression guard.

### Item 3 — modulus bit-length invariant

`numtheory.gen_prime` forces the top two bits:

```python
top_two_bits = 0b11 << (bits - 2)
candidate = secrets.randbits(bits) | top_two_bits | 1
```

Therefore `p >= 3*2^(p_bits-2)` and `q >= 3*2^(q_bits-2)`, so
`n = p*q >= 9*2^(bits-4) = (9/16)*2^bits > 2^(bits-1)`, while `n < 2^bits`.
Hence `n.bit_length() == bits` always, and the old `continue` was unreachable.

Decision: replace the retry with a loud `RuntimeError` ("internal error: p*q
has ... bits, expected ...; gen_prime did not set the top two bits"). A
generator that violates its contract must not be hidden behind up to 100
retries. The test changed from "exhausts 100 attempts" to "raises after the
first pair".

### Item 4 — validate the signature before hashing

`verify` now performs, in order: public-key validation, message type check,
signature type check, `k >= 62` and `len(signature) == k`, `s < n`, and only
then `sha256`. Motivation: the old order hashed first, so a 4 MB message with
a malformed signature spent about 10.9 s before returning `False`.

The message type is checked before the signature gates, so a non-bytes-like
message still raises `TypeError` even when the signature is malformed; tests
cover both mixed cases. Every gate before the hash uses public values, so
there is no side-channel concern.

`verify_digest` keeps its own full sequence, so direct callers behave exactly
as before. The small-modulus test uses the textbook key `(3233, 17)`:
`k = 2 < 62`, so `verify` returns `False` without hashing, and a spy asserts
`sha256` was never called.

### Mutation results for this patch

Each mutation was applied after deleting `__pycache__`, run against
`tests/test_rsa.py`, then restored with `git checkout` and verified with an
empty diff:

| Mutation | Result |
|---|---|
| a1 `compare_digest` -> `==` | compare_digest spy test fails |
| a2 drop the comparison (`return True`) | 12 tests fail (spy plus the forged/message/key tests) |
| b invariant `raise` -> `continue` | bit-length test fails (generic message mismatch) |
| c1 remove the length gate | pre-hash spy test fails (hash called) |
| c2 move the length gate after the hash | pre-hash spy test fails |
| c3 remove the `s >= n` gate | pre-hash spy test fails |
| c4 remove the `k < 62` gate from `verify` | small-modulus spy test fails |

Final state: 85/85 RSA tests, 541/541 full suite, 132/132 rules.

## P6 — File tool (C6)

### Scope

Two new modules: `cse242crypto/filetool.py` (container, key files, commands)
and `cse242crypto/__main__.py` (entry point for `python -m cse242crypto`). The
frozen P0–P5 modules were not modified. `filetool.py` imports only `argparse`,
`os`, `secrets`, `sys`, `collections.abc`, and our own `mac`, `modes`, `rsa`
and `sha256` modules.

Commands: `keygen`, `encrypt`, `decrypt`, `hmac`, `hash`, `sign`, `verify`,
`all`, plus an interactive mode when no command is given.

### Container format

```text
offset 0   : b"CSE2"              magic (4 bytes)
offset 4   : 0x01                  version (1 byte)
offset 5   : IV                   16 random bytes
offset 21  : ciphertext           AES-128-CBC + PKCS#7, n * 16 bytes, n >= 1
offset 21+ct: tag                 HMAC-SHA256, 32 bytes
```

Minimum size is `21 + 16 + 32 = 69` bytes. The IV is fresh
`secrets.token_bytes(16)` per encryption, so encrypting the same plaintext
twice yields different containers. The tag is

```text
tag = HMAC-SHA256(mac_key, magic || version || IV || ciphertext)
```

i.e. everything before the tag, so the header is authenticated too (flipping
the version or IV is detected).

### Why encrypt-then-MAC

The MAC is computed over the ciphertext, and the receiver verifies it before
touching CBC. This is the standard encrypt-then-MAC construction: it avoids
the padding-oracle and MAC-then-encrypt pitfalls. In this tool the ordering is
literal: the HMAC is computed over the file in 64 KiB chunks, compared with
`secrets.compare_digest`, and only a successful comparison leads to reading
the ciphertext, calling `modes.cbc_decrypt`, and atomically writing the output.
A wrong tag produces a clean error and **no output file**. A test spies on
`cbc_decrypt` and proves it is not called for a bad tag, which keeps the CBC
padding-oracle risk unreachable here; the underlying `modes.cbc_decrypt` API
still documents that it has no oracle protection of its own.

### Key separation

`check_key_separation` refuses an AES key equal to the MAC key and a MAC key
that starts with the AES key (the practical form of accidental reuse when the
two files are concatenated or copied). `encrypt_file` and `decrypt_file` call
it as well, so the refusal is not only a CLI nicety. Key generation retries
the random MAC key in the (negligible) event of a collision.

### Key files and permissions

- `aes.key` — bare hex of 16 bytes.
- `mac.key` — bare hex of 32 bytes.
- `rsa_private.key` — `n`, `d`, `p`, `q`, `dp`, `dq`, `qinv` as `name = hex`
  lines.
- `rsa_public.key` — `n`, `e` as `name = hex` lines.

The parser is strict: bad hex, odd-length hex, empty values, non-positive
integers, unknown fields, duplicate fields and missing fields are user errors.
Blank lines and `#` comments are skipped.

Secret files (`aes.key`, `mac.key`, `rsa_private.key`) are created with
`os.open(..., 0o600)` inside the atomic-write helper, so they never exist with
a permissive mode, not even briefly. `rsa_public.key` uses 0o644 (subject to
the process umask). `keygen` refuses to overwrite existing key files without
`--force`.

The `hmac FILE --mackey M` command accepts any non-empty key length, because
it is a general HMAC utility and the RFC 4231 vectors use 20-byte keys.
Container commands require exactly 32 bytes for the MAC key.

### Constant-time tag comparison

The tag comparison uses `secrets.compare_digest`, the same policy as `rsa.py`
(see the P6 pre-step). No private helper is imported from another module. The
lengths are public (32-byte tag), so the comparison is constant-time in the
content dimension that matters.

### Output paths, overwrite policy and atomic writes

- `encrypt FILE` → default `FILE.enc`.
- `decrypt IN` → default `IN` with a trailing `.enc` removed, then `.dec`
  appended; it never defaults to the original file name.
- `sign FILE` → default `FILE.sig`.
- `all FILE` → `FILE.enc` and `FILE.sig`.
- `--force` allows overwriting an existing output; without it the command
  refuses. Input path == output path is always refused.
- Writes go to a uniquely named temporary file in the destination directory,
  created with the final mode, flushed, `fsync`-ed, and `os.replace`-d over the
  destination. A failed run leaves no partial output; the temporary file is
  removed. The existence check is best-effort (there is no locking), which is
  acceptable for a course tool.

### Interactive mode

With no command, the tool prompts `File name to protect:` and then runs `all`
against `./keys`. If `./keys` is missing it prints a notice and asks
`[y/N]`. Only `y`/`yes` generates a 2048-bit key set; anything else is a clean
error. It never generates keys silently. Empty input or EOF is a user error;
Ctrl+C exits 130.

### Error semantics

User errors raise `FileToolError`, which `main` prints as `error: ...` on
stderr and maps to exit code 1. Argparse usage errors exit 2. `verify` prints
`VALID`/`INVALID` and returns 0/1; an invalid signature is not a tool error.
Ctrl+C returns 130. Unexpected exceptions are not swallowed, so genuine bugs
still produce a traceback instead of a misleading message.

### Signatures

`sign` hashes the file with the project's incremental SHA-256 in 64 KiB
chunks and calls `rsa.sign_digest` (RSASSA-PKCS1-v1_5, RFC 8017 Sections 8.2
and 9.2). `verify` recomputes the digest the same way and calls
`rsa.verify_digest`. The file name, size and metadata are **not** part of the
signed data; a mutation that signs the file name instead is caught by the
pycryptodome cross-check and by `verify` itself. Signing never re-reads the
file into one buffer.

### Memory limit and performance

Hashing, HMAC, signing and container tag verification stream in 64 KiB
chunks, so arbitrarily large files are fine for those operations. CBC needs
the whole plaintext/ciphertext at once, so `encrypt_file`/`decrypt_file` load
the file (peak memory is roughly three times the file size). Pure-Python AES
measured about **0.04 MB/s** on the development machine (1 MB encrypt +
decrypt ≈ 51 s); the 1 MB round-trip test is therefore marked
`@pytest.mark.slow`, and the README states the limit. The spec's 0.1–0.5 MB/s
estimate is optimistic for this environment.

### Repository hygiene

`.gitignore` covers `keys/`, `*.key`, `*.enc`, `*.sig` and `*.dec`; a test
asserts this. Tests and demos write only into pytest temporary directories or
ignored paths. No key material is committed.

### Testing and mutation results

52 tests at first (53 after the tag-order test), covering the four required
levels: official SHA-256/HMAC vectors through the file path and the exact
container layout (V1); 200 random files cross-checked against
`hashlib`/`hmac` and pycryptodome signatures in both directions (V2); round
trips for 0, 1, 15, 16, 17, 64 KiB, 64 KiB + 1 and 1 MB (V3); tampering in
every container region, truncation, malformed headers, wrong keys, key reuse,
overwrite policy, corrupt key files, POSIX modes, subprocess CLI, interactive
mode and `.gitignore` (V4).

Mutation checks (each applied after clearing `__pycache__`, then restored and
verified with an empty diff):

| Mutation | Result |
|---|---|
| a skip tag verification | 7 tests fail (wrong MAC, tag flips, tag-order spy) |
| b constant IV | container-layout and IV-uniqueness tests fail |
| c verify tag after decrypting | tag-order spy test fails |
| d allow AES key == MAC key | both key-separation tests fail |
| e off-by-one tag slice | 10 tests fail (all round trips) |
| f sign the file name | V2 cross-check, `all`, modified-file and CLI tests fail |

Final state: 53/53 filetool tests, 594/594 full suite, 132/132 rules.

### Deliberately out of scope

No streaming CBC implementation, compression, password-based key derivation,
file locking, symlink attack protection, or metadata (name/mtime) storage in
the container. The tool protects file contents and integrity, not the file
name or its metadata. Keys are separate files, not a keystore.

## P7 — Documentation, benchmarks and final report

### Scope and non-goals

P7 changes only P7 artefacts: `docs/TEST_RESULTS.md`, `docs/REPORT.md`,
`docs/DECISIONS.md`, `docs/AI_USAGE.md`, `README.md` status/links, and the new
`bench/bench.py`. No file under `cse242crypto/` changed, no test changed, and
`pyproject.toml`, the CI workflow and the AST checker are untouched. The final
suite therefore still contains the same 594 tests that were green at
`phase-6`.

### Report location

The report is `docs/REPORT.md`, a single Markdown document, rather than a
`report/` directory of section files. The AGENTS layout proposed
`report/`; a single file keeps cross-references, word count and conversion to
Word/PDF simple, and keeps all documentation under `docs/`. The README layout
section was updated accordingly.

### Benchmark harness

- `bench/bench.py` is the only new infrastructure. It is a standalone script,
  not a pytest test, so the default test run stays at ~2 minutes.
- It imports only the standard library (`time`, `statistics`, `platform`,
  `csv`, `tempfile`, `os`, `sys`) plus the public project API. It does not
  import any reference crypto library, does not monkey-patch the package, and
  does not modify algorithms.
- Measured operations: SHA-256, HMAC-SHA256, AES-CBC encrypt and decrypt,
  RSA-2048 key generation, RSA sign and verify, and the file tool's
  `encrypt_file`/`decrypt_file`.
- Sizes: 1 KiB, 64 KiB, 256 KiB. A 1 MiB row was intentionally excluded: one
  CBC encryption of 1 MiB takes about 13 s and one decryption about 29 s on
  the benchmark machine, which makes the full matrix unreasonably long. The
  1 MiB round trip is still covered by a slow test. This is a documented
  workload limit, not a silently reduced benchmark.
- Repetitions: 3 per data size, 3 per RSA key generation, 20 per RSA
  sign/verify (cheap operations). Warm-up: one untimed 1 KiB call per
  operation before its timed repetitions. The implementation is pure Python
  with no JIT, so the warm-up only removes first-call allocation noise.
- Reported: mean and median wall time, plus throughput in MiB/s where a data
  size applies. `--csv PATH` writes the raw rows.
- No PNG charts were generated. The AGENTS plan mentioned charts, but P7
  scope is documentation, and a chart adds binary artefacts for no analytical
  value beyond the tables. The CSV option keeps the data available if charts
  are wanted later.
- Benchmarks were run locally on CPython 3.14.10 (the development venv).
  CI covers 3.10–3.12 but does not run the benchmark. The interpreter,
  platform and CPU are printed by the script and recorded with the results,
  because absolute timings are machine-specific.

### Test-results evidence

`docs/TEST_RESULTS.md` records only measured values: 594 passed in the full
suite, 132 in the rules file, per-file counts from `--collect-only`, and the
mutation tables as they were run in P5, the P6 pre-step and P6. It cites the
last code-bearing green CI run (commit `d409df0`, run 48326190636) rather than
a documentation-only run, because P7 changes no package or test code. Local
timings are from the same machine as the benchmarks.

The earlier plan said `TEST_RESULTS.md` would list every vector's
source and result individually. The document instead lists the 31 vectors by
module with their sources and points at `tests/vectors.py` for the exact IDs
and payloads: a duplicate table would rot as soon as a vector is added. This
is a documentation simplification, not a reduction in verification.

### Correction to the earlier `all` plan

The "Planned decisions" section below says `all FILE` would use `./keys` by
default and write to `./out` unless `-o` is given. The implemented behaviour
in P6 is: `all FILE --keys DIR` requires the keys directory explicitly and
writes `FILE.enc` and `FILE.sig`; only the interactive mode (no command) uses
`./keys`. This is intentional: a destructive `all` should not silently pick a
key directory, and `FILE.enc`/`FILE.sig` keep outputs next to the input. The
P6 section and README describe the real behaviour.

## Phase B — Post-P7 hardening decisions (H1, H2)

These two patches were made on the `hardening` branch after the `phase-7`
deliverable. Each touches only `cse242crypto/filetool.py` and its tests; no
algorithm module and no official test vector changed. `main` and the `phase-7`
tag remain at commit `563c0c5`.

### H1 — decrypt from one authenticated snapshot (commit `c00bd4e`)

`decrypt_file` now opens the container once and calls `os.fstat` on that open
file descriptor for the regular-file check and the size, instead of calling
`os.path.getsize` before opening. It reads the header and the remaining bytes
into one in-memory `snapshot`, verifies that `len(snapshot) == size`, and
derives `header`, `ciphertext` and `stored_tag` from that same buffer. The HMAC
is computed over the snapshot and compared with `secrets.compare_digest`; only
after a successful comparison is the same snapshot decrypted and written.

Why: the previous code sized the file with `os.path.getsize`, hashed it through
one file handle, and then reopened the file to re-read the ciphertext through a
second handle. The bytes that were authenticated and the bytes that were
decrypted therefore came from two separate reads, so a file changed between
the reads could be authenticated as one container and decrypted as another. A
single `fstat` plus one read binds authentication and decryption to the same
bytes.

Memory limit: the complete container is buffered, so decryption needs memory
up to the container size (`decrypt_file`'s docstring states this), and CBC adds
its own working buffers on top. There is no streaming CBC path; this is the
documented limit.

### H2 — 0600 decrypted output and best-effort directory fsync (commit `bf676b2`)

- **Decrypted plaintext is written with mode `0o600`.** This is an intentional
  behaviour change from the previous `0o644`: decrypted plaintext is sensitive
  and should not be group- or world-readable by default. The call site is
  `_atomic_write(output_path, plaintext, 0o600)`.
- **The container, signatures and `rsa_public.key` still honor the umask.**
  They use `_atomic_write`'s default `0o644`, which `os.open(..., mode)` filters
  through the process umask. Only `aes.key`, `mac.key`, `rsa_private.key` and
  now decrypted plaintext are forced to `0o600`.
- **The post-rename parent-directory fsync is best-effort and sits outside the
  write error handler.** After the temporary file is fsynced and
  `os.replace`-d over the destination, `_atomic_write` calls
  `_fsync_parent_directory(directory)`. That helper opens the directory, calls
  `os.fsync` and swallows `OSError`. The call is placed after the
  `try/except/finally` write block rather than inside an `except` handler, so a
  directory-fsync failure cannot turn a completed write into an error. The data
  is already written and renamed; only durability of the directory entry after
  a crash is affected. Two tests inject directory-open and directory-fsync
  failures and assert that the write still succeeds and the destination is
  intact.
- **An explicit `fchmod` on the temporary file was considered and rejected as
  redundant.** `os.open(candidate, ..., mode)` already creates the file with
  `mode & ~umask`, and a umask can only clear bits, so passing `0o600` yields
  `0o600` under any umask. The tests confirm `0600` for the secret outputs under
  umask `000` and `077`. No `fchmod` call exists in the committed code.

### Report location

The full report is `docs/REPORT.md`, a single Markdown document with 19
sections, rather than a `report/` directory of section files. The AGENTS.md
layout proposed `report/`; a single file keeps cross-references, word count and
conversion to Word/PDF simple, and keeps all documentation under `docs/`. No
`report/` directory is created, and the README layout section reflects this.
This restates and confirms the P7 decision above.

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
