# Explaining `rsa.py` (C5)

This is a plain-language walkthrough of every public function in
`cse242crypto/rsa.py`, plus the helpers that matter for the oral exam.

## The big picture

RSA works in the multiplicative group modulo `n = p*q`, where `p` and `q` are
large primes. Encryption raises a number to the public exponent `e`; decryption
raises it to the private exponent `d`. Signing is decryption with a structured
message, and verification is encryption followed by a comparison.

The module is deliberately small: key generation, raw RSA, and
RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 Sections 8.2 and 9.2).

## Key representation

```python
PublicKey(n, e)
PrivateKey(n, d, p, q, dp, dq, qinv)
```

Both are `typing.NamedTuple`, so `public.n` works and so does
`n, e = public`. The private tuple stores the CRT values:

- `dp = d mod (p-1)`
- `dq = d mod (q-1)`
- `qinv = q^-1 mod p`

The private tuple deliberately does **not** contain `e`. That keeps the agreed
representation, but it also means the module cannot do a CRT fault check after
signing (see the security notes).

## `generate_keypair(bits=2048, e=65537)`

1. Validate the arguments:
   - `bits` is an int, not a bool, and at least 512.
   - `e` is an odd int at least 3 and smaller than `1 << (bits - 1)`.
2. Split the size: `p_bits = bits // 2`, `q_bits = bits - p_bits`.
3. Repeat at most `MAX_KEYGEN_ATTEMPTS = 100` times:
   - `p = gen_prime(p_bits)`, `q = gen_prime(q_bits)`;
   - reject if `p == q`;
   - reject if `p*q` does not have exactly `bits` bits;
   - reject if `gcd(e, p-1) != 1` or `gcd(e, q-1) != 1`;
   - compute `lam = lcm(p-1, q-1)` with `egcd`;
   - `d = modinv(e, lam)`;
   - return the public key and the CRT private key.
4. If every attempt fails, raise `RuntimeError("could not generate a valid
   RSA key")`.

Why `lcm` instead of `phi(n) = (p-1)(q-1)`? The Carmichael value
`lambda(n) = lcm(p-1, q-1)` also satisfies `e*d = 1 mod lambda(n)` and is
smaller, so `d` is at most `lambda(n)`. Both choices decrypt correctly for
valid RSA messages; RFC 8017 uses the lambda form.

Why does `p*q` always have exactly `bits` bits? `gen_prime` sets the top two
bits of each prime, so each prime is at least `0.75 * 2^(p_bits)` and less
than `2^p_bits`. The product is therefore at least
`0.5625 * 2^bits > 2^(bits-1)` and less than `2^bits`. The bit-length check is
still kept as defense in depth.

Complexity: expected a few candidate attempts; each attempt is dominated by
two `gen_prime` calls (Miller–Rabin inside `numtheory.py`). The 100-attempt
limit turns a broken random source into a clear error instead of an infinite
loop.

What if I change `bits`? For odd `bits`, `q` gets the extra bit. For
`bits < 512`, key generation refuses; the 496/488-bit boundary tests build
keys directly from `gen_prime` instead.

## `encrypt(m, public)`

- Validate the public key: exactly two ints, `n >= 2`, `e >= 3`.
- Require `0 <= m < n`.
- Return `modexp(m, e, n)`.

This is textbook RSA. It is deterministic and multiplicative
(`E(m1)*E(m2) = E(m1*m2)`), so it is not safe for confidential data without
padding. The course API requires it; the file tool uses AES-CBC for
encryption.

Complexity: `O(log e)` modular multiplications; `e = 65537` makes this fast.

What if `m` is negative or too large? `ValueError`, because RSA is defined on
residues in `[0, n)`.

## `decrypt(c, private)`

- Validate the private key structurally (see `_validate_private`).
- Require `0 <= c < n`.
- Apply Garner's CRT recombination:

```text
m1 = c^dp mod p
m2 = c^dq mod q
h  = qinv*(m1 - m2) mod p
m  = m2 + h*q
```

Why is this correct? `m1` is the message modulo `p`, `m2` is the message
modulo `q`. The value `h*q + m2` is congruent to `m2` modulo `q` and to `m1`
modulo `p` (because `h` was chosen to fix the difference), so by the Chinese
Remainder Theorem it is the message modulo `p*q = n`. The result is always in
`[0, n)`.

Why is it faster? Two exponentiations with roughly half-size exponents and
moduli cost much less than one full-size exponentiation with `d`. At the sizes
used here the speed-up is roughly a factor of two to four.

Edge cases: a malformed private key raises `ValueError` before any arithmetic.
A wrong but structurally valid key produces a wrong result; there is no fault
check.

## `sign(message, private)` and `sign_digest(digest32, private)`

`sign` is exactly:

```python
sign_digest(sha256(message), private)
```

`sign_digest` is the streaming-friendly entry point used by the file tool.
It does not hash again; the caller supplies exactly 32 bytes.

Steps:

1. Validate the private key structurally.
2. Require `digest32` to be bytes-like and exactly 32 bytes.
3. Compute `k = (n.bit_length() + 7) // 8`, the modulus length in bytes.
4. Build the EMSA-PKCS1-v1_5 encoded message (RFC 8017 Section 9.2):

```text
EM = 0x00 || 0x01 || 0xFF...FF || 0x00 || DigestInfo || digest
```

   `DigestInfo` is the 19-byte DER prefix for SHA-256:
   `3031300d060960864801650304020105000420`. The number of `0xFF` bytes is
   `k - 51 - 3`; RFC 8017 requires at least 8, so `k` must be at least 62.
5. Raise `ValueError` if `k < 62`.
6. Compute `s = EM^d mod n` using the same CRT helper as decryption.
7. Return `s.to_bytes(k, "big")`, which preserves leading zero bytes.

Why is the signature deterministic? PKCS#1 v1.5 has no randomness. That is
also one of its weaknesses compared with RSA-PSS.

What if I remove the padding? The scheme becomes textbook RSA and is trivially
forgeable; the `0x00 0x01 0xFF...` structure is what makes verification
meaningful.

What if I strip leading zeros from the signature? A signature is a fixed-width
`k`-byte string in RFC 8017. Stripping zeros would make some valid signatures
fail a length check, so `to_bytes(k)` is required. There is a test that finds
a signature starting with `0x00` and checks that it still verifies.

## `verify(message, signature, public)` and `verify_digest(digest32, signature, public)`

`verify` checks the cheap public values before hashing:

```python
n = public.n
msg = bytes(message)            # TypeError if not bytes-like
sig = bytes(signature)          # TypeError if not bytes-like
k = (n.bit_length() + 7) // 8
if k < 62 or len(sig) != k:
    return False
if int.from_bytes(sig, "big") >= n:
    return False
return verify_digest(sha256(msg), sig, public)
```

The message type is checked first, so a non-bytes-like message raises
`TypeError` even when the signature is malformed. The length and `s < n` gates
are public values, so there is no side-channel concern; they exist so a
malformed signature cannot force a multi-second hash of an attacker-supplied
message (about 10.9 s for 4 MB with this pure-Python SHA-256).

`verify_digest`:

1. Validate the public key.
2. Require a 32-byte bytes-like digest (`ValueError` otherwise).
3. Compute `k`. If `k < 62`, return `False` (the key cannot hold a SHA-256
   `DigestInfo`).
4. Require a bytes-like signature (`TypeError` otherwise). If its length is
   not exactly `k`, return `False`.
5. Convert to an integer `s`; if `s >= n`, return `False`.
6. Recover `EM_recovered = s^e mod n`, left-padded to `k` bytes.
7. Rebuild the canonical `EM` from the digest.
8. Compare all `k` bytes with `secrets.compare_digest` and return the result.

Why rebuild instead of parse? Parsing the recovered bytes is where many
historical PKCS#1 v1.5 verification bugs lived: a parser may accept extra
bytes, wrong lengths, or a non-canonical structure. Rebuilding the one and
only valid `EM` and comparing the whole thing is simpler and rejects any
deviation, including an extra `0x00` before `T`.

Why constant-time compare? For signatures the value is public, but
`secrets.compare_digest` avoids an early exit on the first differing byte as
a general hygiene rule. The lengths are public, so an early length check is
fine.

What raises and what returns `False`?

- non-bytes-like signature: `TypeError` (caller bug);
- digest not 32 bytes: `ValueError` (caller bug);
- bad signature bytes, wrong length, all-zero, `s >= n`, wrong message, wrong
  key, non-canonical encoding: `False`;
- modulus too small: `False`.

## `_validate_private`

The check is structural and cheap:

- exactly seven ints (bool rejected);
- `p, q >= 2`, `p != q`;
- `n == p*q`;
- `d >= 1`;
- `dp == d mod (p-1)`;
- `dq == d mod (q-1)`;
- `(qinv*q) mod p == 1`.

It does not test that `p` and `q` are prime, and it cannot check
`e*d = 1 mod lambda(n)` because there is no `e`. A key that passes these
checks can still be cryptographically wrong; the checks catch accidental
corruption and wrong field order.

## Security notes

- Textbook RSA (`encrypt`/`decrypt`) is deterministic and multiplicative. Do
  not use it for confidentiality.
- PKCS#1 v1.5 signatures are deterministic and have known Bleichenbacher-style
  pitfalls when verification is sloppy. This implementation rebuilds and
  compares the whole encoding to avoid them. RSA-PSS is the modern
  alternative.
- The pure-Python modular exponentiation is not constant-time; timing side
  channels are possible.
- There is no CRT fault check, because the private key has no `e`. Verify
  signatures with the public key after signing if fault resistance matters.
- 512-bit keys in the tests are for speed only; use 2048 bits or more in any
  real setting.

## Quick oral checklist

1. Why `lambda(n)` and not `phi(n)`?
2. Write the Garner formula from memory and explain why it produces `m mod n`.
3. Why does signing use CRT too?
4. Draw `EM` and give `tLen` and the minimum `k`.
5. Why preserve leading zero bytes in the signature?
6. Why rebuild `EM` instead of parsing the recovered bytes?
7. Which failures return `False`, and which are `TypeError`/`ValueError`?
8. Why is there no CRT fault check?
9. Why is textbook RSA insecure?
10. Why is PKCS#1 v1.5 not the modern default?
