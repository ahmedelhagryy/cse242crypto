# Explaining `sha256.py` (C4, SHA-256)

This walks through `cse242crypto/sha256.py`. It implements SHA-256 from FIPS
180-4 using only Python integers, and provides both a one-shot function and an
incremental class used by HMAC and the file tool.

## The big picture

SHA-256 maps a message of any length to 32 bytes. It processes the message in
64-byte (512-bit) blocks. Each block is expanded into 64 32-bit words and fed
through 64 rounds of bitwise mixing, updating eight 32-bit state words.

The module uses:

- 64 round constants `K` (FIPS 180-4 Section 4.2.2);
- eight initial state words `H(0)` (Section 5.3.3);
- big-endian 32-bit words (Section 3.1);
- the padding rule of Section 5.1.1.

`K` and `H(0)` are hard-coded and cited, which AGENTS.md explicitly allows.
They are standard constants, not answers to test cases, and they are not
256-entry tables.

## `_as_bytes_like(value, name)`

Accepts `bytes`, `bytearray` and `memoryview`, copies to `bytes`, and raises
`TypeError` otherwise. Hashing never mutates the caller's buffer.

## `_rotr(value, shift)`

Rotates a 32-bit word right by `shift` bits:

```text
((value >> shift) | (value << (32 - shift))) & 0xFFFFFFFF
```

The mask discards anything above 32 bits. SHA-256 uses rotations (not plain
shifts) in all of its mixing functions, because a rotation is invertible and
spreads bits without losing them.

## `_compress(state, block)`

Applies one SHA-256 compression function to the eight-word `state` in place
(FIPS 180-4 Section 6.2.2).

**Message schedule.** The first 16 words are read from the 64-byte block:

```text
W[i] = int.from_bytes(block[4*i : 4*i+4], "big")
```

For `i = 16..63`:

```text
sigma0 = rotr(W[i-15], 7)  ^ rotr(W[i-15], 18) ^ (W[i-15] >> 3)
sigma1 = rotr(W[i-2], 17)  ^ rotr(W[i-2], 19) ^ (W[i-2] >> 10)
W[i]   = (W[i-16] + sigma0 + W[i-7] + sigma1) mod 2^32
```

The two right shifts are logical shifts, not rotations, exactly as the
standard specifies. The `& 0xFFFFFFFF` keeps every word at 32 bits.

**Rounds.** Load `a..h` from the state, then for `i = 0..63`:

```text
Sigma1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
Ch     = (e & f) ^ ((~e) & g)
temp1  = (h + Sigma1 + Ch + K[i] + W[i]) mod 2^32
Sigma0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
Maj    = (a & b) ^ (a & c) ^ (b & c)
temp2  = (Sigma0 + Maj) mod 2^32
```

Then shift the registers (`h=g`, `g=f`, ...), set `e = d + temp1` and
`a = temp1 + temp2`, all modulo `2^32`.

Finally, add the working variables back into the state, word by word, modulo
`2^32`. This feed-forward is what makes the compression function non-invertible
in practice.

Why `Ch` and `Maj`? `Ch` chooses bits from `f` or `g` depending on `e`; `Maj`
is the majority vote of `a`, `b`, `c`. Together with the two `Sigma` functions
they provide the diffusion and non-linearity of SHA-256.

Why mask after every addition? Python integers are unbounded; without the mask
the words would grow and the result would not be SHA-256.

Complexity per block: 64 rounds with constant work, so `O(1)` per block and
`O(n)` for an `n`-byte message.

## `class SHA256`

Incremental hasher with `update(data)` and `digest()`.

State:

- `_state`: the eight 32-bit words, initialized from `_H0`;
- `_buffer`: a `bytearray` holding fewer than 64 unprocessed bytes;
- `_length`: total message length in bytes.

### `update(data)`

1. Convert `data` to `bytes`.
2. Add its length to `_length`.
3. Append it to `_buffer`.
4. While the buffer has at least 64 bytes, compress the first block and delete
   it from the front.

Why buffer? The caller may pass chunks of any size (the file tool uses 64 KiB).
Only complete 64-byte blocks can be compressed; the tail waits for more data
or for padding.

### `digest()`

Returns 32 bytes **without consuming or mutating** the hasher:

1. Copy the state and the buffered tail.
2. Compute the bit length `(self._length * 8) & (2**64 - 1)`. The mask matches
   the 64-bit length field; messages longer than `2^61` bytes would wrap, which
   is the standard's defined behaviour.
3. Compute the number of zero bytes so that `buffer + 0x80 + zeros + 8` is a
   multiple of 64:

```text
zero_bytes = (56 - (len(buffer) + 1) % 64) % 64
```

4. Build the tail: `buffer || 0x80 || zeros || bit_length.to_bytes(8, "big")`.
5. Compress every 64-byte piece of the tail into the copied state.
6. Concatenate the eight state words as big-endian 4-byte values.

Why copy? Repeated `digest()` calls must agree, and `update()` may continue
after a digest. Consuming the state would break both properties. The tests check
idempotent digests and update-after-digest.

Padding edge cases:

- 55 bytes: `0x80` followed immediately by the 8-byte length (no extra zero
  bytes) — one block.
- 56 bytes: `0x80`, 63 zero bytes, then the length — two blocks, because the
  length field needs eight bytes and `56 + 1 + 8 > 64`.
- 64 bytes: a full extra padding block.
- Empty input: one padding block.

These are the classic off-by-one points; the tests cover 0, 1, 55, 56, 63, 64,
65, 119, 120 and 128 bytes, and the 1,000,000-byte `a` vector.

## `sha256(data)`

A thin wrapper:

```text
hasher = SHA256(); hasher.update(data); return hasher.digest()
```

It returns 32 bytes and raises `TypeError` for non-bytes-like input.

## What if I change X?

- **Word endianness**: reading the block little-endian or writing the digest
  little-endian produces a different, non-standard hash. FIPS 180-4 is
  big-endian here.
- **Rotation vs shift**: replacing a rotation with a shift in `Sigma` or
  `sigma` breaks the avalanche and every vector.
- **Mask**: removing `& 0xFFFFFFFF` lets words grow and changes the result.
- **Padding**: using 64 instead of 56 in the zero-byte formula gives one block
  too few or too many at the 56-byte boundary.
- **Length units**: using bytes instead of bits in the length field gives a
  different hash for every non-empty message.
- **`digest()` mutation**: compressing into `self._state` instead of a copy
  would make a second `digest()` wrong and prevent further `update()` calls.

## Security notes

- SHA-256 is collision-resistant as far as public cryptanalysis shows; this
  implementation is a direct transcription of FIPS 180-4.
- The implementation is pure Python and not constant-time, but hashing public
  data does not usually require it. HMAC comparisons are separate and use
  `secrets.compare_digest` in the file tool.
- No reference library is imported; `hashlib` appears only in tests.

## Quick oral checklist

1. Why 64-byte blocks and 32-bit words?
2. Write the padding rule and explain the 55/56-byte boundary.
3. Write `sigma0`/`sigma1` and `Sigma0`/`Sigma1` from memory.
4. What do `Ch` and `Maj` compute?
5. Why mask after every addition?
6. Why does `update` keep a buffer?
7. Why does `digest` copy the state?
8. Why is the length field in bits, big-endian, and 64 bits wide?
