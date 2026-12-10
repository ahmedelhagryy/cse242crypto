# Explaining `aes.py` (C2, AES-128)

This is a plain-language walkthrough of `cse242crypto/aes.py`. The module
implements AES-128 exactly as specified by FIPS 197. It uses the field
arithmetic from `gf256.py` and computes every table it needs; no S-box or Rcon
literal is copied into the library.

## The big picture

AES encrypts one 16-byte block under a 16-byte key. It expands the key into 11
round keys (176 bytes), then applies 10 rounds of byte substitution, row
shifting, column mixing and key addition. The last round omits MixColumns.

Two conventions matter for every function:

- **The state is column-major** (FIPS 197 Section 3.4). Byte `i` of the input
  goes to row `i % 4`, column `i // 4`. `_bytes_to_state` and
  `_state_to_bytes` are exact inverses of each other.
- **All arithmetic on bytes is in GF(2^8)** (FIPS 197 Section 4.2), imported
  from `gf256.py` as `gf_mul` and `gf_inv`.

## `_rotl8(value, shift)`

Rotates an 8-bit value left by `shift` bits:

```text
((value << shift) | (value >> (8 - shift))) & 0xFF
```

The mask keeps the result in one byte. This is the rotation used by the affine
S-box transform. `shift` is always between 1 and 4 in this module.

## `_build_sbox()`

Computes all 256 S-box entries once at import time.

For each byte `x`:

1. `s = gf_inv(x)`; by convention `gf_inv(0) = 0`.
2. Apply the FIPS 197 Section 5.1.1 affine transform:

```text
b = s ^ rotl8(s,1) ^ rotl8(s,2) ^ rotl8(s,3) ^ rotl8(s,4) ^ 0x63
```

3. Store `b`.

The `0x63` constant and the four rotations are exactly the standard affine
map. Because `gf_inv(0) = 0`, the first entry becomes `0x63`, as required.

Why compute it? The project forbids copying a 256-entry S-box table into the
library, and computing it makes the construction explainable. The tests compare
the result against the FIPS 197 Figure 7 table, which is embedded only in
`tests/test_aes.py`.

Complexity: 256 inversions plus a constant number of byte operations. This is
a one-time import cost.

## `_build_inverse_sbox(sbox)`

Builds the inverse table by recording, for every index `i`, that
`inverse_sbox[sbox[i]] = i`.

Because the S-box is a permutation of `[0, 255]`, every slot is filled exactly
once. A quick sanity check is that `inverse_sbox[0x63] == 0`.

Why build it instead of recomputing? It is a direct inversion of the actual
computed table, so the forward and inverse directions cannot drift apart.

## `_build_rcon()`

Generates the ten AES round constants by repeated GF(2^8) doubling:

```text
Rcon[1] = 0x01, Rcon[i] = xtime(Rcon[i-1])
```

The resulting sequence is `01 02 04 08 10 20 40 80 1B 36`. It is generated with
`gf_mul(value, 2)`, not typed as a literal table, matching FIPS 197 Section 5.2
and the project's table rule.

`_RCON` is indexed in the key schedule as `_RCON[index // 4 - 1]` for schedule
words `index = 4, 8, ..., 40`, which is exactly `Rcon[1]` through `Rcon[10]`.

## Input guards

- `_as_bytes_like` accepts `bytes`, `bytearray` and `memoryview`, returns an
  immutable `bytes`, and raises `TypeError` otherwise.
- `_require_block` additionally requires exactly 16 bytes and raises
  `ValueError` with the argument name.

Every public function uses these guards, so a wrong key or block length never
reaches the round functions. The input object is never mutated; `bytes(value)`
copies it.

## State helpers

`_bytes_to_state(block)` returns a 4×4 list:

```text
state[row][column] = block[4*column + row]
```

`_state_to_bytes(state)` reads the bytes back in the same column-major order.
The two functions are inverses; a test can round-trip any 16-byte block through
them.

`_add_round_key(state, round_key)` XORs the state with the 16-byte round key
using the same column-major index. XOR is its own inverse, which is why
encryption and decryption can both call it without a separate inverse.

## `_sub_bytes` and `_inv_sub_bytes`

`_sub_bytes` replaces every state byte with `_SBOX[byte]` (FIPS 197 Section
5.1.1). `_inv_sub_bytes` uses `_INV_SBOX` (Section 5.3.2). Applying one after
the other is the identity.

## `_shift_rows` and `_inv_shift_rows`

`_shift_rows` rotates row `r` left by `r` positions (FIPS 197 Section 5.1.2):
row 0 is unchanged, row 1 moves one byte, row 2 two bytes and row 3 three
bytes.

`_inv_shift_rows` rotates right by `r` (Section 5.3.1). The slice expressions
`state[row][row:] + state[row][:row]` and
`state[row][-row:] + state[row][:-row]` are the two directions. Row 0 is
skipped because a zero rotation is a no-op.

Why is the row shift important? It spreads bytes across columns before
MixColumns, so after a few rounds every output byte depends on many input
bytes.

## `_mix_columns` and `_inv_mix_columns`

`_mix_columns` treats each column as a polynomial and multiplies it by the
fixed circulant matrix (FIPS 197 Section 5.1.3):

```text
[2 3 1 1]
[1 2 3 1]
[1 1 2 3]
[3 1 1 2]
```

The code writes out the four output bytes explicitly, using `gf_mul(a, 2)` and
`gf_mul(a, 3)` and plain XOR for the coefficient 1.

`_inv_mix_columns` uses the inverse matrix (Section 5.3.3):

```text
[14 11 13  9]
[ 9 14 11 13]
[13  9 14 11]
[11 13  9 14]
```

All four input bytes of a column are saved before any output is written, so the
in-place update cannot read a value it already overwrote.

Why these matrices? They are inverses in GF(2^8), so `InvMixColumns` undoes
`MixColumns`. The tests rely on the full FIPS 197 ciphertexts, which would fail
if either matrix were wrong.

## `expand_key(key16)`

Expands a 16-byte key into 11 round keys of 16 bytes each (FIPS 197 Section
5.2).

The 16-byte key is split into four 4-byte words `w[0]..w[3]`. The remaining 40
words are generated in order:

- copy `w[i-1]`;
- every fourth word (`i % 4 == 0`) applies:
  - RotWord: move the first byte to the end;
  - SubWord: apply the S-box to each byte;
  - XOR `Rcon[i/4]` into the first byte;
- XOR the result with `w[i-4]`.

The 44 words are then grouped into 11 round keys, four words each.

Why is the key schedule correct? It is the exact recurrence in FIPS 197. The
tests check the full Appendix A.1 schedule, including the last round key
`d014f9a8 c9ee2589 e13f0cc8 b6630ca6`.

Edge case: a key that is not exactly 16 bytes raises `ValueError` before any
schedule work. AES-192/256 schedules are not implemented; the API is AES-128
only.

Complexity: 40 word expansions, each a handful of byte operations plus one
S-box lookup per byte in SubWord. This is negligible compared with the rounds.

What if I change the Rcon indexing? The first Rcon must be `0x01`, not `0x02`;
an off-by-one produces a wrong but self-consistent schedule, which the FIPS
vectors catch.

## `encrypt_block(block16, key16)`

Encrypts one block (FIPS 197 Section 5.1).

1. Validate the block and expand the key.
2. Convert the block to the state.
3. `AddRoundKey` with round key 0.
4. Nine full rounds (`round_index = 1..9`):
   `SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey`.
5. Final round: `SubBytes`, `ShiftRows`, `AddRoundKey` with round key 10,
   **without** `MixColumns`.
6. Convert the state back to bytes.

Why no MixColumns in the last round? FIPS 197 defines it that way; adding it
would produce a different ciphertext. The FIPS 197 Appendix B and C.1 vectors
would fail immediately.

Complexity: ten rounds of constant work, so `O(1)` per block. In practice it is
slow because it is pure Python, not because the algorithm is asymptotically
expensive.

## `decrypt_block(block16, key16)`

Decrypts one block by applying the inverse transformations in reverse order
(FIPS 197 Section 5.3).

1. Validate the block and expand the key.
2. Convert to the state and `AddRoundKey` with round key 10.
3. For `round_index = 9..1`:
   `InvShiftRows`, `InvSubBytes`, `AddRoundKey`, `InvMixColumns`.
4. Final inverse round: `InvShiftRows`, `InvSubBytes`, `AddRoundKey` with
   round key 0.
5. Convert back to bytes.

Why this order? The code follows the InvCipher sequence in FIPS 197 Section
5.3 exactly: start with round key 10, apply the inverse round transformation
`InvShiftRows`, `InvSubBytes`, `AddRoundKey`, `InvMixColumns` for rounds 9 down
to 1, then finish with `InvShiftRows`, `InvSubBytes`, `AddRoundKey` with round
key 0. The code implements this "straightforward inverse cipher" rather than
the equivalent inverse cipher, because it is easier to read and match against
the standard.

Edge cases: `decrypt_block(encrypt_block(x, k), k) == x` for every block and
key; the tests also check all-zero and random blocks. A wrong key produces
garbage, not an error.

## Security and performance notes

- AES itself is secure; this implementation is not hardened against timing or
  cache side channels. S-box lookups are table lookups, and pure Python is not
  constant-time.
- The S-box is computed from `gf_inv`, so there is no 256-entry literal table
  to audit.
- `expand_key` is called on every block by both public functions. That is
  simple and correct but slower than caching a schedule for repeated use; the
  file tool and modes accept the cost.
- The module is AES-128 only: 16-byte keys and 16-byte blocks.

## Quick oral checklist

1. Draw the column-major state mapping for byte `i`.
2. Write the affine S-box formula and explain why `S[0] = 0x63`.
3. Why is the S-box a permutation, and how is the inverse table built?
4. What does ShiftRows do to each row?
5. Write the MixColumns matrix and its inverse.
6. Walk through the key schedule recurrence and the role of Rcon.
7. Why does the final encryption round omit MixColumns?
8. Give the inverse-cipher order and explain why it is reversed.
9. What happens with a 15-byte block or a 32-byte key?
