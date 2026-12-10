# Explaining `gf256.py` (C2, field arithmetic)

This is a plain-language walkthrough of `cse242crypto/gf256.py`, the finite
field used by AES. It is deliberately tiny: two public functions and one input
guard.

## The big picture

AES does not multiply bytes as ordinary integers. It multiplies them as
elements of the finite field GF(2^8), defined by the irreducible polynomial

```text
m(x) = x^8 + x^4 + x^3 + x + 1        (0x11B)
```

as specified by FIPS 197 Section 4.2. In this field:

- addition is bitwise XOR (there is no carry);
- multiplication is polynomial multiplication modulo `m(x)`;
- every nonzero element has a multiplicative inverse, which AES uses to build
  its S-box.

The module implements multiplication with shift-and-add ("xtime") and the
inverse with exponentiation, using only Python integers.

## `_require_element(value, name)`

Validates a field element. It accepts only an `int` in `[0, 255]` and rejects
`bool` even though `bool` subclasses `int`, so `True` cannot silently mean the
element `1`.

- non-int or bool: `TypeError`;
- out-of-range int: `ValueError` naming the value.

Why be strict? Every value entering the field arithmetic should be a byte. An
out-of-range integer would produce a result that no longer fits the field, and
a silent wrap would hide a bug in the caller.

## `gf_mul(a, b)`

Multiplies two field elements and returns a value in `[0, 255]`.

The algorithm is the standard shift-and-add from FIPS 197 Section 4.2.1:

```text
product = 0
while b:
    if b & 1: product ^= a
    carry = a & 0x80
    a = (a << 1) & 0xFF
    if carry: a ^= 0x1B
    b >>= 1
```

What each step means:

- `if b & 1: product ^= a` adds the current shifted copy of `a` when the low
  bit of `b` is set. Addition in this field is XOR.
- `carry = a & 0x80` remembers whether the next shift would leave degree 7.
- `a << 1` multiplies the polynomial by `x`; `& 0xFF` keeps the low byte.
- When the old high bit was set, the shifted polynomial has an `x^8` term.
  XOR-ing `0x1B` is exactly subtracting `m(x)`, because
  `0x11B = 0x100 ^ 0x1B`; the `x^8` bit is already gone after `& 0xFF`.
- `b >>= 1` moves to the next bit of the multiplier.

Why does it terminate? `b` loses one bit per iteration, so the loop runs at
most eight times.

Complexity: `O(8)` = constant time in practice, with a fixed eight-iteration
bound.

Edge cases: `gf_mul(0, x) == 0` and `gf_mul(x, 0) == 0`; both arguments are
validated before use.

What if I change `_REDUCTION`? `0x1B` is the low byte of `0x11B`; using
`0x11B` directly after masking would double-count the high bit and produce
wrong products. What if I forget the `carry` test? The reduction would be
applied even when no `x^8` term appeared, which is also wrong. The FIPS 197
`{57}·{83} = {c1}` example and the 1000 random cross-checks with pycryptodome
catch both mistakes.

## `gf_inv(a)`

Returns the multiplicative inverse of `a` in GF(2^8).

The multiplicative group has order 255. For every nonzero `a`, Lagrange's
theorem gives `a^255 = 1`, so `a * a^254 = 1`. Therefore `a^254` is the
inverse. This is FIPS 197 Section 4.2's construction used by the S-box.

The code computes `a^254` by square-and-multiply over the bits of 254, calling
`gf_mul` for every multiplication. The built-in `pow` is deliberately not used;
the project forbids it.

Special case: `gf_inv(0)` returns `0`. Zero has no inverse, but AES defines the
S-box entry for zero through the affine transform, and the project API requires
this convention. The tests check it explicitly.

Complexity: the loop runs over the eight bits of 254, with one squaring per bit
and one multiply per set bit: eight squarings plus seven multiplies, so 15
`gf_mul` calls in total. Each `gf_mul` is at most eight shift-and-add steps.

Edge cases:

- input outside `[0, 255]` or non-int: `TypeError`/`ValueError` from
  `_require_element`;
- `gf_inv(0) == 0`;
- for every nonzero `a`, `gf_mul(a, gf_inv(a)) == 1`; the tests check all 255
  nonzero elements.

What if I change the exponent from 254? `a^255` is always 1 for nonzero `a`,
so any exponent congruent to `254 mod 255` works, but 254 is the smallest
positive one and is the standard choice. Using `a^255` would return `a`, not
the inverse.

Why not use the extended Euclidean algorithm on polynomials? That is a valid
alternative, but the exponentiation version reuses `gf_mul`, is short, and
matches the S-box explanation in FIPS 197.

## How this module is used

`aes.py` computes the S-box once at import time from `gf_inv` and the affine
transform. Consequently:

- the S-box is a computed table, not a copied 256-byte literal;
- the same `gf_mul` is used by MixColumns and InvMixColumns;
- the inverse S-box is built by inverting the computed forward table.

The project rule checker scans this module for a 256-entry literal; there is
none.

## Security and edge-case notes

- `gf_mul` and `gf_inv` are not secret-dependent in control flow beyond the
  value of `b`/`a`, and they run a fixed small number of iterations. They are
  not a hardened constant-time implementation, but this is a course library.
- The field element range is enforced on every public call, so an
  out-of-range byte cannot silently wrap.
- `gf_inv(0) == 0` is a deliberate API convention; callers must not treat it
  as a real inverse.

## Quick oral checklist

1. Why does AES use GF(2^8) instead of integer arithmetic?
2. Why is addition XOR, and what is the irreducible polynomial?
3. Explain why `a ^= 0x1B` after the shift implements reduction.
4. Why is `a^254` the inverse for nonzero `a`?
5. Why is `gf_inv(0)` defined as 0?
6. What is the time complexity of `gf_mul` and `gf_inv`?
7. What breaks if the reduction constant is wrong?
8. How does the S-box use this module without copying a table?
