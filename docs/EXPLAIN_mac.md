# Explaining `mac.py` (C4, HMAC-SHA256)

This walks through `cse242crypto/mac.py`, an implementation of HMAC-SHA256
from RFC 2104. It reuses the package's own SHA-256 and imports no `hmac` or
`hashlib`.

## The big picture

HMAC turns a hash function into a keyed message authentication code:

```text
HMAC(K, text) = H((K' xor opad) || H((K' xor ipad) || text))
```

where `H` is SHA-256, the block size is 64 bytes, `ipad` is `0x36` repeated 64
times, `opad` is `0x5c` repeated 64 times, and `K'` is the key normalized to
exactly one block (RFC 2104 Section 2).

A tag proves that someone who knows the key produced the message. Without the
key, an attacker cannot compute the tag, and changing any message byte changes
the tag.

## `_as_bytes_like(value, name)`

Accepts `bytes`, `bytearray` and `memoryview`, copies to `bytes`, and raises
`TypeError` otherwise. Keys and messages are never mutated.

## `_normalise_key(key)`

Returns a key of exactly 64 bytes:

1. Convert the key to `bytes`.
2. If it is longer than 64 bytes, replace it with `sha256(key)`. The hash is
   32 bytes.
3. Zero-pad on the right to 64 bytes.

Why hash a long key? RFC 2104 Section 2 specifies it: HMAC's security proof
assumes a key no longer than the block size. Hashing maps any long key to 32
bytes without weakening it.

Why zero-pad? The inner and outer pads are XORed with a full block-sized key.
A shorter key is extended with zero bytes; this is part of the definition, not
a secret leak.

Edge cases:

- an empty key becomes 64 zero bytes; the construction still works;
- exactly 64 bytes is used as-is;
- 65 bytes is hashed to 32 and then padded; the RFC 4231 cases 6 and 7 cover
  keys longer than the block size.

## `class HMAC`

Incremental HMAC object with `update(message)` and `digest()`.

### `__init__(key)`

1. Normalize the key to 64 bytes.
2. Compute `_outer_key = K' xor opad` and store it.
3. Create an inner `SHA256` and immediately feed it `K' xor ipad`.

The inner hash is therefore already primed with the ipad block. Every later
`update` only appends message bytes, so a large message can be streamed without
buffering it.

### `update(message)`

Validates the message is bytes-like and forwards it to the inner SHA-256. This
can be called any number of times, with chunks of any size.

### `digest()`

1. `inner_digest = self._inner.digest()`. The package's SHA-256 `digest` is
   non-destructive, so the inner state is not consumed.
2. Create a fresh outer `SHA256`.
3. Feed it `_outer_key`, then `inner_digest`.
4. Return the outer digest (32 bytes).

Why a fresh outer hasher each time? `digest()` must be repeatable and must not
prevent further `update()` calls. Recomputing the outer hash from the stored
opad key and the current inner digest gives the same result every time and
costs only two extra SHA-256 compressions.

Complexity: two SHA-256 passes over the message plus a constant outer pass, so
`O(n)` time and `O(1)` state beyond the SHA-256 buffers. The inner pass streams;
the message is never copied as a whole by this module.

## `hmac_sha256(key, message)`

A one-shot wrapper:

```text
mac = HMAC(key); mac.update(message); return mac.digest()
```

It returns 32 bytes and raises `TypeError` for non-bytes-like inputs.

## Constant-time comparison

`mac.py` has no verification function and does not compare tags. That is
deliberate: the C4 API only produces tags. The file tool compares a container
tag with `secrets.compare_digest`, never with `==`, before decrypting. A
content comparison that exits on the first differing byte can leak how many
prefix bytes were correct.

## What if I change X?

- **Swap `ipad` and `opad`**: the tag changes and no RFC 4231 vector matches.
  The order is inner `0x36`, outer `0x5c`.
- **Forget to hash long keys**: a key longer than 64 bytes would be truncated
  or padded incorrectly, and RFC 4231 cases 6/7 would fail.
- **Use a 32-byte block size**: SHA-256's block size is 64 bytes; using 32
  changes every tag.
- **Skip zero-padding**: XORing a short key with a 64-byte pad would either
  fail or implicitly zero-extend; the explicit padding makes the construction
  match RFC 2104.
- **Make `digest()` consume the inner state**: a second `digest()` would differ
  and `update()` after `digest()` would be wrong. The tests check both
  properties.
- **Compare tags with `==`**: functionally correct but leaks timing; the file
  tool uses `secrets.compare_digest`.

## Security notes

- HMAC-SHA256 is a standard MAC; this implementation follows RFC 2104 exactly.
- The tag is 32 bytes. Truncating it weakens forgery resistance; the file tool
  uses the full tag.
- The implementation is pure Python and not constant-time. For MAC
  verification, the tag comparison is the security-critical part, and that is
  constant-time in the file tool.
- HMAC does not encrypt; it authenticates. The file tool uses encrypt-then-MAC
  with separate AES and MAC keys.

## Quick oral checklist

1. Write the HMAC formula and identify the inner and outer hashes.
2. Why is a long key hashed first, and what is the block size?
3. Why are `ipad` and `opad` different constants?
4. Why zero-pad the key?
5. Why does `digest()` create a fresh outer hasher?
6. Why is `secrets.compare_digest` preferred to `==` for tags?
7. What is the difference between HMAC and encryption?
8. Which RFC defines HMAC, and which RFC supplies the test vectors?
