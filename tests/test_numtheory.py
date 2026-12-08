"""V1–V4 tests for the number-theory module (C1).

V1: fixed cases and known primes/composites.
V2: 1000 random inputs compared with Python's ``pow``/``math.gcd`` and
    pycryptodome's reference primality test (tests may use reference tools).
V3: algebraic round trips / reconstruction.
V4: zero, negative, empty, invalid and non-invertible inputs.
"""

from __future__ import annotations

import math
import secrets

import pytest
from Crypto.Util.number import isPrime

from cse242crypto.numtheory import crt, egcd, gen_prime, is_probable_prime, modinv, modexp
from vectors import VECTORS, Vector

SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _trial_division_prime(n: int) -> bool:
    """Independent reference for small n; not used by the library."""

    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    divisor = 3
    while divisor * divisor <= n:
        if n % divisor == 0:
            return False
        divisor += 2
    return True


# ---------------------------------------------------------------------------
# V1 — fixed vectors and known values
# ---------------------------------------------------------------------------


def test_v1_egcd_known_case() -> None:
    payload = _vector("V1-NT-EGCD-240-46").payload
    g, x, y = egcd(payload["a"], payload["b"])
    assert (g, x, y) == (payload["g"], payload["x"], payload["y"])
    assert payload["a"] * x + payload["b"] * y == g


def test_v1_modinv_known_case() -> None:
    payload = _vector("V1-NT-MODINV-3-11").payload
    result = modinv(payload["a"], payload["m"])
    assert result == payload["expected"]
    assert (payload["a"] * result) % payload["m"] == 1


def test_v1_modexp_known_case() -> None:
    payload = _vector("V1-NT-MODEXP-4-13-497").payload
    assert modexp(payload["base"], payload["exp"], payload["mod"]) == payload["expected"]


def test_v1_crt_known_case() -> None:
    payload = _vector("V1-NT-CRT-2-3-2").payload
    result = crt(payload["residues"], payload["moduli"])
    assert result == payload["expected"]
    for residue, modulus in zip(payload["residues"], payload["moduli"]):
        assert result % modulus == residue % modulus


def test_v1_known_primes() -> None:
    for value in _vector("V1-NT-PRIMES").payload["values"]:
        assert is_probable_prime(value) is True, value


def test_v1_known_composites_and_edges() -> None:
    for value in _vector("V1-NT-COMPOSITES").payload["values"]:
        assert is_probable_prime(value) is False, value


def test_v1_carmichael_numbers_are_rejected() -> None:
    for value in _vector("V1-NT-CARMICHAEL").payload["values"]:
        assert is_probable_prime(value) is False, value


def test_v1_strong_pseudoprimes_are_rejected() -> None:
    for value in _vector("V1-NT-STRONG-PSEUDOPRIMES").payload["values"]:
        assert is_probable_prime(value) is False, value


def test_v1_small_range_matches_trial_division() -> None:
    for value in range(0, 300):
        assert is_probable_prime(value) is _trial_division_prime(value), value


def test_v1_gen_prime_properties() -> None:
    for bits in (2, 3, 4, 8, 16, 32, 64, 128):
        prime = gen_prime(bits)
        assert prime.bit_length() == bits
        assert prime & 1 == 1
        assert prime >> (bits - 2) == 0b11
        assert is_probable_prime(prime) is True
    assert gen_prime(2) == 3
    assert gen_prime(3) == 7


# ---------------------------------------------------------------------------
# V2 — 1000 random inputs against reference implementations
# ---------------------------------------------------------------------------


def test_v2_egcd_random_1000() -> None:
    for _ in range(1000):
        a = secrets.randbits(32)
        b = secrets.randbits(32)
        if secrets.randbelow(2):
            a = -a
        if secrets.randbelow(2):
            b = -b

        g, x, y = egcd(a, b)
        assert g == math.gcd(abs(a), abs(b))
        assert a * x + b * y == g
        assert g >= 0


def test_v2_modinv_random_1000() -> None:
    checked = 0
    while checked < 1000:
        modulus = secrets.randbelow(200_000) + 2
        value = secrets.randbelow(modulus)
        if math.gcd(value, modulus) != 1:
            continue

        inverse = modinv(value, modulus)
        assert inverse == pow(value, -1, modulus)
        assert 0 <= inverse < modulus
        checked += 1


def test_v2_modexp_random_1000() -> None:
    for _ in range(1000):
        base = secrets.randbits(32)
        if secrets.randbelow(2):
            base = -base
        exponent = secrets.randbits(10)
        modulus = secrets.randbits(14) + 1  # includes modulus == 1
        assert modexp(base, exponent, modulus) == pow(base, exponent, modulus)


def test_v2_crt_random_1000() -> None:
    for _ in range(1000):
        count = secrets.randbelow(4) + 1
        start = secrets.randbelow(len(SMALL_PRIMES) - count + 1)
        moduli = SMALL_PRIMES[start : start + count]
        residues = tuple(secrets.randbelow(modulus) for modulus in moduli)

        result = crt(residues, moduli)
        product = 1
        for modulus in moduli:
            product *= modulus
        assert 0 <= result < product
        for residue, modulus in zip(residues, moduli):
            assert result % modulus == residue % modulus


def test_v2_primality_random_1000() -> None:
    for _ in range(1000):
        value = secrets.randbits(64) | 1  # odd, 1..2^64-1
        assert is_probable_prime(value) is isPrime(value), value


# ---------------------------------------------------------------------------
# V3 — algebraic round trips and reconstruction
# ---------------------------------------------------------------------------


def test_v3_modinv_involution_100() -> None:
    checked = 0
    while checked < 100:
        modulus = secrets.randbelow(100_000) + 2
        value = secrets.randbelow(modulus)
        if math.gcd(value, modulus) != 1:
            continue
        assert modinv(modinv(value, modulus), modulus) == value % modulus
        checked += 1


def test_v3_modexp_composition_100() -> None:
    for _ in range(100):
        base = secrets.randbelow(10_000)
        first = secrets.randbelow(40)
        second = secrets.randbelow(40)
        modulus = secrets.randbelow(10_000) + 1
        left = modexp(modexp(base, first, modulus), second, modulus)
        right = modexp(base, first * second, modulus)
        assert left == right


def test_v3_crt_reconstruction_is_unique() -> None:
    moduli = (5, 7, 11)
    product = 5 * 7 * 11
    seen: set[int] = set()
    for residue_five in range(5):
        for residue_seven in range(7):
            for residue_eleven in range(11):
                result = crt((residue_five, residue_seven, residue_eleven), moduli)
                assert 0 <= result < product
                assert result not in seen
                seen.add(result)
    assert len(seen) == product


# ---------------------------------------------------------------------------
# V4 — edge cases, invalid inputs and type checks
# ---------------------------------------------------------------------------


def test_v4_egcd_zero_and_negative_inputs() -> None:
    for a, b in ((0, 0), (0, 5), (5, 0), (-240, 46), (240, -46), (-240, -46)):
        g, x, y = egcd(a, b)
        assert g == math.gcd(abs(a), abs(b))
        assert a * x + b * y == g
        assert g >= 0


def test_v4_modinv_edge_cases() -> None:
    assert modinv(0, 1) == 0
    assert modinv(5, 1) == 0
    for value, modulus in ((0, 5), (2, 4), (6, 9), (3, 0), (3, -5)):
        with pytest.raises(ValueError):
            modinv(value, modulus)


def test_v4_modexp_edge_cases() -> None:
    assert modexp(0, 0, 7) == 1
    assert modexp(0, 0, 1) == 0
    assert modexp(2, 0, 13) == 1
    assert modexp(5, 0, 1) == 0
    assert modexp(2, 10, 1) == 0
    assert modexp(-2, 3, 5) == 2
    assert modexp(2, 3, 2) == 0
    for exponent, modulus in ((-1, 5), (3, 0), (3, -1)):
        with pytest.raises(ValueError):
            modexp(2, exponent, modulus)


def test_v4_primality_edge_cases() -> None:
    assert is_probable_prime(2) is True
    assert is_probable_prime(3) is True
    for value in (-7, 0, 1, 4, 9, 25, 49):
        assert is_probable_prime(value) is False
    with pytest.raises(ValueError):
        is_probable_prime(17, rounds=0)
    with pytest.raises(ValueError):
        is_probable_prime(17, rounds=-1)


def test_v4_gen_prime_rejects_invalid_sizes() -> None:
    for bits in (1, 0, -1):
        with pytest.raises(ValueError):
            gen_prime(bits)
    with pytest.raises(TypeError):
        gen_prime(2.5)
    with pytest.raises(TypeError):
        gen_prime(True)


def test_v4_crt_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        crt([], [])
    with pytest.raises(ValueError):
        crt([1], [2, 3])
    with pytest.raises(ValueError):
        crt([1, 2], [4, 6])  # not pairwise coprime
    with pytest.raises(ValueError):
        crt([1], [0])
    with pytest.raises(ValueError):
        crt([1], [-5])


def test_v4_crt_accepts_modulus_one_and_negative_residues() -> None:
    assert crt([0], [1]) == 0
    assert crt([0, 1], [1, 2]) == 1
    assert crt([-1], [5]) == 4
    assert crt([-2, 3], [5, 7]) == 3


@pytest.mark.parametrize(
    "call",
    [
        lambda: egcd(1.0, 2),
        lambda: egcd(1, "2"),
        lambda: modinv("3", 11),
        lambda: modexp(2, "3", 5),
        lambda: is_probable_prime("7"),
        lambda: is_probable_prime(7, rounds=2.5),
        lambda: gen_prime("8"),
        lambda: crt(["x"], [2]),
        lambda: crt([1], ["2"]),
    ],
)
def test_v4_type_errors(call) -> None:
    with pytest.raises(TypeError):
        call()
