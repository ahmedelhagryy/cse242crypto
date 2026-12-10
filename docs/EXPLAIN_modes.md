# Explaining `modes.py` (C3, CBC/CTR/PKCS#7)

This walks through `cse242crypto/modes.py`: PKCS#7 padding, Cipher Block
Chaining (CBC) and Counter (CTR) mode. It uses `aes.encrypt_block` and
`aes.decrypt_block`; no reference library is involved.

Standards: NIST SP 800-38A Section 6.2 (CBC) and Section 6.5 (CTR), and
RFC 5652 Section 6.3 (PKCS#7 padding).

## The big picture

AES encrypts exactly 16 bytes. To encrypt an arbitrary message, the module
uses one of two modes:

- **CBC** chains blocks: each plaintext block is XORed with the previous
  ciphertext block before encryption. It needs padding and is sequential.
- **CTR** turns AES into a stream cipher: encrypt a counter block, XOR the
  keystream with the data. It needs no padding, can handle partial blocks, and
  encryption equals decryption.

The public API always returns `bytes` and never mutates its input. Two internal
helpers exist only to test the official no-padding/full-counter vectors.

## Input helpers

- `_as_bytes_like(value, name)` accepts `bytes`, `bytearray` and `memoryview`,
  copies to `bytes`, and raises `TypeError` otherwise.
- `_require_length(value, name, length)` adds an exact-length check and raises
  `ValueError` with the expected length.
- `_require_key`, `_require_iv` and `_require_counter_block` all require 16
  bytes.
- `_require_block_size(block)` requires an `int` in `[1, 255]` and rejects
  `bool`. The upper bound is 255 because RFC 5652 padding stores the padding
  length in a single byte.

Why `[1, 255]`? A PKCS#7 padding byte is `n` repeated `n` times; if the block
size were 256, the value 256 could not be stored in one byte.

`_xor_bytes(left, right)` XORs two byte strings and stops at the shorter one.
The `zip` behaviour is what makes the final partial CTR block work.

## `pkcs7_pad(data, block=16)`

Appends PKCS#7 padding (RFC 5652 Section 6.3).

```text
padding_length = block - (len(data) % block)
return data + bytes([padding_length]) * padding_length
```

Key property: padding is **always** added, even when the input length is
already a multiple of `block`. In that case `padding_length == block`, so a
full extra block is appended. An empty input becomes one block of `0x10`
(for the default block size).

Why always? Without it, a plaintext ending in `01`-like bytes would be
ambiguous at unpad time. Always padding makes the final byte a reliable count,
and `pkcs7_unpad` can recover the exact original length.

Edge cases: `block` out of range raises `ValueError`; a non-bytes-like `data`
raises `TypeError`; the input is not mutated.

## `pkcs7_unpad(data, block=16)`

Removes and validates padding. It raises `ValueError` for every malformed case:

1. the input is empty;
2. the length is not a multiple of `block`;
3. the last byte is not in `1..block`;
4. any of the final `padding_length` bytes differs from `padding_length`.

Only after all four checks does it return `payload[:-padding_length]`.

Why check every padding byte instead of only the last one? A single-byte check
would accept `... 02 01` as two bytes of padding; the standard requires `n`
copies of `n`. The V4 tests explicitly cover pad byte 0, a pad byte larger than
the block, and inconsistent pad bytes.

Security: this validation is **not constant-time**, and the function is not an
oracle-resistant API. In a network protocol, an attacker could learn whether
padding was valid and mount a padding-oracle attack. The file tool avoids this
by verifying an HMAC before calling CBC decryption. The standalone CBC API is
documented as unauthenticated.

## `_cbc_raw_encrypt(key, iv, plaintext)`

CBC without padding (SP 800-38A Section 6.2).

```text
C_0 = IV
C_i = E(P_i xor C_{i-1})
```

Implementation: keep `previous = IV`; for each 16-byte block, XOR it with
`previous`, encrypt, append the ciphertext, and set `previous` to that
ciphertext.

The input length must be a multiple of 16. Empty input is allowed and returns
`b""`, which is needed for the official vectors and for the padded wrapper's
edge cases.

Why chain? Each ciphertext block depends on all previous plaintext, so
identical plaintext blocks produce different ciphertext blocks, and reordering
blocks is detected by decryption.

## `_cbc_raw_decrypt(key, iv, ciphertext)`

CBC without padding (SP 800-38A Section 6.2).

```text
P_i = D(C_i) xor C_{i-1}
```

Implementation: keep `previous = IV`; for each ciphertext block, decrypt it,
XOR with `previous`, append the plaintext, and set `previous` to the current
ciphertext block. This is the exact inverse of `_cbc_raw_encrypt`.

Why is the previous **ciphertext** used, not the previous plaintext? That is
the CBC definition; it is also what makes decryption parallelisable and what
makes a one-bit ciphertext change affect two plaintext blocks.

## `cbc_encrypt(key, iv, plaintext)`

The public padded CBC encryptor.

1. Validate key and IV (16 bytes each) and convert the plaintext.
2. `padded = pkcs7_pad(plaintext, 16)`.
3. Return `_cbc_raw_encrypt(key, iv, padded)`.

Because padding is always added, the ciphertext is always at least one block,
even for an empty plaintext.

IV requirements: the IV must be unpredictable and unique per message. This API
accepts the IV from the caller; it does not generate one. The file tool
generates a fresh random IV with `secrets.token_bytes(16)` for every
encryption.

## `cbc_decrypt(key, iv, ciphertext)`

The public padded CBC decryptor.

1. Validate key and IV.
2. Require a non-empty ciphertext whose length is a multiple of 16; otherwise
   `ValueError`.
3. Decrypt the raw chain.
4. `pkcs7_unpad` the result, which may raise `ValueError`.

What happens with a wrong key or a tampered ciphertext? The decrypted bytes are
garbage. Usually `pkcs7_unpad` raises `ValueError`. With probability roughly
`1/256`, a random last byte happens to be a valid padding length and the
following bytes happen to match, so garbage plaintext is returned. This is
inherent to unauthenticated CBC; the V4 test accepts either outcome but
requires that the original plaintext is never returned.

What if the ciphertext is empty? `ValueError`. A padded CBC ciphertext can
never be empty because padding always adds a block.

## `_ctr_xcrypt(key, counter_block16, data)`

CTR with a full 16-byte initial counter block (SP 800-38A Section 6.5).

```text
O_i = E(CB_i)
C_i = P_i xor O_i
CB_{i+1} = CB_i + 1   (128-bit big-endian)
```

Implementation:

1. Convert the counter block to a 128-bit integer.
2. For each 16-byte chunk of data:
   - reject if the counter is `>= 2**128`;
   - encrypt the counter as 16 big-endian bytes;
   - XOR the chunk with the keystream, using `zip` so the last partial chunk
     only consumes the needed prefix;
   - increment the counter.
3. Return the XOR result.

Why a full 128-bit counter? The official SP 800-38A F.5 vector starts from a
16-byte block such as `f0f1...ff`, which the public 8-byte-nonce API cannot
express. This helper is what the vector test calls. The public API wraps it.

Overflow: the check before each block means a counter value of `2**128 - 1` is
still usable for one block; any further block raises `ValueError`. Because the
counter is 128 bits, the `to_bytes(16)` call cannot overflow.

Empty data returns `b""`; the loop body never runs.

## `ctr_crypt(key, nonce8, data)`

The public CTR API.

1. Validate the key (16 bytes), the nonce (exactly 8 bytes) and the data.
2. Compute `block_count = ceil(len(data) / 16)`.
3. Reject `block_count > 2**64` with `ValueError`.
4. Build `counter_block = nonce8 || b"\x00" * 8`.
5. Call `_ctr_xcrypt` with that initial block.

So the layout is:

```text
nonce (8 bytes) || 64-bit big-endian counter, starting at 0
```

The inner helper increments the whole 128-bit block, but the public guard
ensures the counter never carries out of its low 64 bits: at most `2**64`
blocks are allowed, with counter values `0 .. 2**64 - 1`.

Encryption and decryption are the same function: XOR with the same keystream.
Empty data returns `b""`.

Why is the overflow guard described as defensive? An in-memory `bytes` object
with `2**64` blocks would need 256 EiB, so no real input can reach it. The
guard documents the counter limit and makes the internal helper's overflow
path testable.

Determinism and nonce reuse: CTR keystream depends only on the key and the
initial counter. Reusing a nonce with the same key reuses the keystream, and
XORing two ciphertexts then reveals the XOR of the plaintexts. The file tool
does not use CTR, but the API still requires the caller to supply a fresh
nonce.

## Complexity and memory

Both CBC and CTR process the input one 16-byte block at a time, so time is
`O(n)` AES calls for `n` blocks. They build the whole output in a `bytearray`,
so memory is `O(n)`. There is no streaming public API; the file tool documents
the CBC memory limit.

## What if I change X?

- **Pad length formula** (`block - len % block`): using `(-len) % block` gives
  the same value; dropping the "always add a block" behaviour would make
  unpadding ambiguous.
- **Unpad checks**: removing the all-bytes check accepts malformed padding and
  would let some corrupt ciphertexts through.
- **CBC XOR operand**: XORing with the previous plaintext instead of the
  previous ciphertext is not CBC and will not interoperate.
- **CTR counter start**: starting at 1 instead of 0 breaks the SP 800-38A
  vector and the documented layout.
- **CTR increment width**: incrementing only 8 bits would repeat the keystream
  every 256 blocks and fail the F.5 vector (which needs carries into the high
  bytes).

## Quick oral checklist

1. Write the PKCS#7 padding formula and explain why a full block is added.
2. Which malformed paddings must raise, and why check every pad byte?
3. Write the CBC encryption and decryption equations.
4. Why is the previous ciphertext block used for the XOR?
5. What happens with a wrong CBC key, and why can it sometimes return garbage?
6. Write the CTR keystream and counter equations.
7. Why does the public API use an 8-byte nonce, and what does the internal
   helper add?
8. Why is the 64-bit overflow guard unreachable in practice?
9. Why must a CTR nonce never be reused with the same key?
