"""Number theory primitives for C1.

Implemented from scratch using Python integers and ``secrets`` only.  There is
no use of ``pow``, ``math``, ``random`` or any crypto/number-theory library.

References:
- Extended Euclidean algorithm and Bezout coefficients: standard number theory
  (the identity ``g = a*x + b*y`` is checked by the tests).
- Modular exponentiation: square-and-multiply / binary exponentiation.
- Miller-Rabin: FIPS 186-4, Appendix C.3 (probabilistic primality testing).
- Chinese Remainder Theorem: standard CRT construction with pairwise-coprime
  moduli.
"""

from __future__ import annotations

import secrets


def _require_int(value: object, name: str) -> int:
    """Return *value* as an int or raise ``TypeError``.

    ``bool`` is rejected even though it subclasses ``int``: accepting ``True``
    as a modulus or bit count would hide call-site mistakes.
    """

    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    return value


def _sieve(limit: int) -> tuple[int, ...]:
    """Return all primes <= *limit* using the sieve of Eratosthenes."""

    if limit < 2:
        return ()
    flags = bytearray(b"\x01") * (limit + 1)
    flags[0] = 0
    flags[1] = 0
    candidate = 2
    while candidate * candidate <= limit:
        if flags[candidate]:
            multiple = candidate * candidate
            while multiple <= limit:
                flags[multiple] = 0
                multiple += candidate
        candidate += 1
    return tuple(value for value in range(2, limit + 1) if flags[value])


# Trial-division primes for Miller-Rabin.  The table is computed, not typed.
_SMALL_PRIMES = _sieve(1000)
_SMALL_PRIME_SET = frozenset(_SMALL_PRIMES)


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return ``(g, x, y)`` such that ``g = gcd(a, b) = a*x + b*y``.

    The algorithm is iterative (no recursion) and normalizes the gcd to be
    non-negative.  It works for positive, negative and zero inputs.

    Complexity: O(log(min(|a|, |b|))) integer divisions.
    """

    a = _require_int(a, "a")
    b = _require_int(b, "b")

    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    g, x, y = old_r, old_s, old_t
    if g < 0:
        g, x, y = -g, -x, -y
    return g, x, y


def modinv(a: int, m: int) -> int:
    """Return the inverse of *a* modulo *m*, in ``[0, m)``.

    Raises ``ValueError`` if ``m < 1`` or if ``gcd(a, m) != 1``.  The special
    case ``m == 1`` returns 0, the only residue modulo 1.

    Complexity: O(log(min(|a|, m))) via the extended Euclidean algorithm.
    """

    a = _require_int(a, "a")
    m = _require_int(m, "m")
    if m < 1:
        raise ValueError("m must be >= 1")
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m}")
    return x % m


def modexp(base: int, exp: int, mod: int) -> int:
    """Return ``base**exp mod mod`` by square-and-multiply.

    ``exp`` must be non-negative and ``mod`` must be at least 1.  ``mod == 1``
    returns 0.  A negative ``base`` is reduced modulo ``mod`` first.

    Complexity: O(log(exp)) modular multiplications.
    """

    base = _require_int(base, "base")
    exp = _require_int(exp, "exp")
    mod = _require_int(mod, "mod")
    if exp < 0:
        raise ValueError("exp must be >= 0")
    if mod < 1:
        raise ValueError("mod must be >= 1")
    if mod == 1:
        return 0

    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Return whether *n* passes a Miller-Rabin probable-prime test.

    Small primes are handled by trial division first, so small inputs and even
    numbers return quickly.  Remaining candidates are tested with *rounds*
    independent random bases drawn from ``secrets``.  A composite is accepted
    with probability at most ``4**(-rounds)``.

    This is a probabilistic test: it is suitable for RSA prime generation, not
    for a mathematical proof of primality.

    Complexity: O(rounds * log(n)) modular multiplications after trial division.
    """

    n = _require_int(n, "n")
    rounds = _require_int(rounds, "rounds")
    if rounds < 1:
        raise ValueError("rounds must be >= 1")

    if n < 2:
        return False
    if n in _SMALL_PRIME_SET:
        return True
    if n % 2 == 0:
        return False

    # Trial division removes most composites cheaply before Miller-Rabin.
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return False

    # Write n - 1 = d * 2**s with d odd.
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        base = secrets.randbelow(n - 3) + 2  # uniform in [2, n-2]
        value = modexp(base, d, n)
        if value == 1 or value == n - 1:
            continue
        for _ in range(s - 1):
            value = (value * value) % n
            if value == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int) -> int:
    """Generate a random prime with exactly *bits* bits.

    The candidate always has its top two bits set and is odd.  Those choices
    make the product of two same-size generated primes have exactly the
    requested RSA modulus size.  The candidate must pass Miller-Rabin.

    Raises ``ValueError`` if ``bits < 2``.

    Complexity: expected O(bits) candidate trials, each dominated by trial
    division and Miller-Rabin.
    """

    bits = _require_int(bits, "bits")
    if bits < 2:
        raise ValueError("bits must be >= 2")

    top_two_bits = 0b11 << (bits - 2)
    while True:
        candidate = secrets.randbits(bits) | top_two_bits | 1
        if is_probable_prime(candidate):
            return candidate


def crt(
    residues: list[int] | tuple[int, ...],
    moduli: list[int] | tuple[int, ...],
) -> int:
    """Solve the simultaneous congruences ``x = residues[i] (mod moduli[i])``.

    The moduli must be pairwise coprime.  The return value is the unique
    solution in ``[0, product(moduli))``.  Negative residues are normalized.

    Raises ``ValueError`` for empty inputs, mismatched lengths, non-positive
    moduli, or moduli that are not pairwise coprime.

    Complexity: O(k**2 log M) for k congruences and product M.
    """

    try:
        residue_list = list(residues)
        modulus_list = list(moduli)
    except TypeError:
        raise TypeError("residues and moduli must be iterables of ints") from None

    if not residue_list or not modulus_list:
        raise ValueError("residues and moduli must not be empty")
    if len(residue_list) != len(modulus_list):
        raise ValueError("residues and moduli must have the same length")

    for residue in residue_list:
        _require_int(residue, "residue")
    for modulus in modulus_list:
        _require_int(modulus, "modulus")
        if modulus < 1:
            raise ValueError("moduli must be >= 1")

    # Pairwise-coprime check (gcd(1, anything) == 1, so modulus 1 is allowed).
    for left in range(len(modulus_list)):
        for right in range(left + 1, len(modulus_list)):
            if egcd(modulus_list[left], modulus_list[right])[0] != 1:
                raise ValueError("moduli must be pairwise coprime")

    product = 1
    for modulus in modulus_list:
        product *= modulus

    result = 0
    for residue, modulus in zip(residue_list, modulus_list):
        partial = product // modulus
        result += (residue % modulus) * partial * modinv(partial % modulus, modulus)

    return result % product
