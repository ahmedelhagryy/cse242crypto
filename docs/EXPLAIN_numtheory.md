# Explaining `numtheory.py` (C1)

This walks through every public function in `cse242crypto/numtheory.py`, plus
the helpers that matter for the oral exam. The module uses only Python
integers and `secrets`; it never calls `pow`, `math`, `random` or a reference
library.

## The big picture

`numtheory.py` supplies the arithmetic that RSA needs:

- `egcd` and `modinv` for inverses modulo a number;
- `modexp` for fast modular exponentiation;
- `is_probable_prime` and `gen_prime` for prime generation (Miller–Rabin,
  FIPS 186-4 Appendix C.3);
- `crt` for the Chinese Remainder Theorem.

Everything is iterative and written from first principles, so the code can be
explained line by line.

## `_require_int(value, name)`

A small guard used by every public entry point. It accepts an `int` and rejects
`bool`, because `True` and `False` are `int` subclasses in Python and would
otherwise be silently accepted as `1` and `0`. It raises `TypeError` with the
argument name.

Why: a modulus of `True` is almost certainly a call-site bug, not an intent.

## `_sieve(limit)` and `_SMALL_PRIMES`

`_sieve` is the sieve of Eratosthenes: allocate a byte per number up to
`limit`, clear `0` and `1`, then cross out multiples of each prime starting at
`prime * prime`. It returns a tuple of primes.

`_SMALL_PRIMES = _sieve(1000)` is computed once at import time and is **not** a
hand-typed table. This matters for the project rule that forbids literal
256-entry tables in the library.

Complexity: `O(limit log log limit)` time and `O(limit)` memory. A limit of
1000 is tiny and is only used for cheap trial division.

## `egcd(a, b)`

Returns `(g, x, y)` with `g = gcd(a, b) = a*x + b*y`.

The implementation keeps three pairs of values (`old_r/r`, `old_s/s`,
`old_t/t`) and runs the Euclidean algorithm iteratively:

```text
quotient = old_r // r
(old_r, r) = (r, old_r - quotient*r)
(old_s, s) = (s, old_s - quotient*s)
(old_t, t) = (t, old_t - quotient*t)
```

When `r` becomes zero, `old_r` is the gcd and `old_s`, `old_t` are the Bézout
coefficients. If the gcd comes out negative, all three values are negated, so
`g` is always non-negative.

Why iterative? Python's recursion limit is unnecessary here; a loop cannot hit
it, and it is easy to trace.

Edge cases:

- `egcd(0, 0)` returns `(0, 1, 0)`: the gcd is 0 and the identity
  `0 = 0*1 + 0*0` holds.
- Negative inputs work; the coefficients are not unique, so tests check the
  identity and the gcd value rather than one particular pair (except for the
  fixed positive `egcd(240, 46)` vector).

Complexity: `O(log(min(|a|, |b|)))` integer divisions.

What if I change the normalization? Without the sign flip, `g` could be
negative for some negative inputs; `modinv` relies on `g == 1`, so a negative
gcd would break inversion. The tests check the non-negative contract.

## `modinv(a, m)`

Returns the inverse of `a` modulo `m`, always in `[0, m)`.

Steps:

1. Type-check `a` and `m`.
2. Reject `m < 1` with `ValueError`.
3. Call `egcd(a, m)`. If `g != 1`, raise `ValueError`: the inverse exists only
   when `gcd(a, m) = 1`.
4. Return `x % m`. The modulo normalizes a negative Bézout coefficient into
   the canonical range.

Special case: `modinv(a, 1)` returns `0`, because modulo 1 there is only one
residue. The gcd is 1 for every `a`, so this is consistent.

Edge cases: negative `a` is accepted and reduced by the final `% m`; a
non-invertible pair raises `ValueError`, not `ZeroDivisionError`.

Complexity: `O(log(min(|a|, m)))`, inherited from `egcd`.

What if I remove the `% m`? `x` can be negative (for example `modinv(3, 11)`),
and callers such as RSA key generation expect a canonical positive exponent.
The test suite checks the range.

## `modexp(base, exp, mod)`

Returns `base**exp mod mod` by square-and-multiply. This is the only
exponentiation routine in the package; the built-in `pow` is forbidden by the
project rules.

Steps:

1. Type-check all three arguments.
2. Reject `exp < 0` and `mod < 1` with `ValueError`.
3. `mod == 1` returns `0` immediately (only one residue exists).
4. Reduce `base %= mod`, including negative bases.
5. Loop while `exp > 0`:
   - if the low bit is set, multiply `result` by `base` modulo `mod`;
   - square `base` modulo `mod`;
   - shift `exp` right by one.

Why it works: the binary digits of `exp` select which powers of two of `base`
are multiplied together, and every multiplication is reduced modulo `mod`, so
the integers never grow beyond roughly `mod²`.

Edge cases: `exp == 0` with `mod > 1` returns `1`, including `base == 0`
(mathematically `0^0` is defined as 1 here, matching the usual modular
convention). A negative exponent is rejected rather than silently computing an
inverse.

Complexity: `O(log exp)` modular multiplications, `O(1)` extra space.

What if I change `exp >>= 1` to a division? It would be slower and would behave
differently for negative values, but negatives are rejected first.

## `is_probable_prime(n, rounds=40)`

Miller–Rabin probable-prime test, following FIPS 186-4 Appendix C.3.

Order of checks:

1. Type-check `n` and `rounds`; reject `rounds < 1`.
2. `n < 2` is not prime.
3. If `n` is one of the sieved primes up to 1000, return `True`.
4. If `n` is even, return `False`.
5. Trial-divide by every prime up to 1000. This cheaply removes most
   composites and also handles all small inputs.
6. Write `n - 1 = d * 2**s` with `d` odd, by halving until odd and counting
   the halvings.
7. For each of `rounds` bases:
   - draw `base` uniformly from `[2, n-2]` with `secrets.randbelow(n - 3) + 2`;
   - compute `value = base^d mod n` with `modexp`;
   - accept the base if `value == 1` or `value == n-1`;
   - otherwise square up to `s-1` times; accept if some square is `n-1`;
   - if neither happens, `n` is composite, return `False`.
8. Return `True` if every round passed.

Why 40 rounds? A composite survives one random-base round with probability at
most `1/4`, so 40 independent rounds bound the error by `4**-40`, far below any
realistic failure budget. The exact default is required by the project API.

Edge cases: Carmichael numbers and strong pseudoprimes must be rejected; the
tests include 561, 41041 and base-2 strong pseudoprimes. The Mersenne primes
`2^61 - 1` and `2^127 - 1` are accepted. The function is probabilistic: it is
suitable for RSA key generation, not a mathematical proof.

Complexity: about `O(rounds * log n)` modular multiplications after trial
division, plus the cheap sieve work.

What if I lower `rounds`? The test error bound gets worse; `rounds=1` is not
acceptable for key generation. What if I use `random` instead of `secrets`?
The project forbids it, and a predictable base sequence would weaken the test.

## `gen_prime(bits)`

Generates a random prime with exactly `bits` bits.

Steps:

1. Type-check `bits`; reject `bits < 2`.
2. Build a mask with the top two bits set: `0b11 << (bits - 2)`.
3. Loop:
   - draw `secrets.randbits(bits)`;
   - OR in the top-two-bits mask and `1` (force odd);
   - return the candidate if `is_probable_prime` accepts it.

Why the top two bits? They force the candidate into
`[0.75 * 2^(bits-1), 2^bits)`, so the product of two same-size generated
primes is guaranteed to have exactly `2*bits` bits. RSA key generation relies
on this to produce a modulus of the requested size. Only the top bit would
guarantee `bits` bits alone, but two top bits give the stronger product
property used by `generate_keypair`.

Edge cases: `bits == 2` can only produce 3 (binary `11`), and `bits == 3` can
only produce 7 (binary `111`), because the top two bits and the low bit are
fixed; the tests rely on this determinism.

Complexity: by the prime number theorem, about `O(bits)` candidates are tried
on average, each dominated by trial division and Miller–Rabin.

What if I remove `| 1`? Half the candidates would be even and rejected
immediately, roughly doubling the work. What if I set only the top bit? The
modulus-size invariant would no longer hold, and `generate_keypair` would have
to retry.

## `crt(residues, moduli)`

Solves the simultaneous congruences `x ≡ residues[i] (mod moduli[i])` and
returns the unique solution in `[0, product(moduli))`.

Steps:

1. Convert both inputs to lists; a non-iterable raises `TypeError`.
2. Reject empty inputs and mismatched lengths with `ValueError`.
3. Type-check every residue and modulus; reject `modulus < 1`.
4. Check every pair of moduli for `gcd == 1`. Modulus 1 is allowed, because
   `gcd(1, anything) == 1` and it adds no constraint.
5. Compute the product `M`.
6. For each congruence:
   - `partial = M // modulus`;
   - add `(residue % modulus) * partial * modinv(partial % modulus, modulus)`.
7. Return the sum modulo `M`.

Why it works: `partial` is the product of all other moduli, so it is `0` modulo
every other modulus. Multiplying it by the inverse of `partial` modulo the
current modulus gives a term that is `1` modulo the current modulus and `0`
modulo the others. Summing the terms isolates each residue, and the final
`% M` gives the canonical solution.

Edge cases: negative residues are normalized by `residue % modulus`; the empty
case and non-coprime moduli raise `ValueError`; a single modulus returns
`residue % modulus`.

Complexity: `O(k**2 log M)` for `k` congruences, because of the pairwise gcd
checks and the `k` modular inverses.

What if I skip the pairwise-coprime check? `modinv` would raise for a
non-invertible `partial`, but the error would be less clear and the CRT
uniqueness guarantee would not hold. The explicit check documents the
precondition.

## Security and edge-case notes

- Prime generation uses `secrets`, never `random`; the tests and the AST rule
  checker enforce this.
- Miller–Rabin is probabilistic, but 40 rounds make the error negligible for
  key generation.
- `modexp` is not constant-time. The pure-Python implementation can leak timing
  information, which is acceptable for a course library but not for a hardened
  deployment.
- All public functions reject `bool` explicitly to avoid accidental `0`/`1`
  moduli or bit counts.

## Quick oral checklist

1. Why is `egcd` iterative, and what does the identity `g = a*x + b*y` mean?
2. Why does `modinv` need `gcd(a, m) = 1`, and what does it return for `m = 1`?
3. Walk through square-and-multiply for a small exponent.
4. Write the Miller–Rabin decomposition `n-1 = d*2^s` and explain the witness
   loop.
5. Why do we force the top two bits in `gen_prime`?
6. What breaks if the moduli in `crt` are not pairwise coprime?
7. Why is `modexp` not constant-time, and does that matter here?
8. Which inputs raise `TypeError` and which raise `ValueError`?
