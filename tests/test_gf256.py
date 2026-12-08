"""V1–V4 tests for GF(2**8) arithmetic (C2).

V1: the FIPS 197 worked examples and S-box inverse anchors.
V2: exhaustive multiplication against an independent polynomial reference and
    brute-force inverses.
V3: field identities, associativity/distributivity and inverse involution.
V4: type and range validation.
"""

from __future__ import annotations

import secrets

import pytest

from cse242crypto.gf256 import gf_inv, gf_mul
from vectors import VECTORS, Vector


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _reference_gf_mul(a: int, b: int) -> int:
    """Independent test-only reference: carry-less multiply, then reduce."""

    product = 0
    for bit in range(8):
        if (b >> bit) & 1:
            product ^= a << bit
    for degree in range(14, 7, -1):
        if (product >> degree) & 1:
            product ^= 0x11B << (degree - 8)
    return product


def _reference_inverse(value: int) -> int:
    if value == 0:
        return 0
    for candidate in range(1, 256):
        if _reference_gf_mul(value, candidate) == 1:
            return candidate
    raise AssertionError(f"no inverse found for {value:#04x}")


# ---------------------------------------------------------------------------
# V1 — FIPS 197 worked examples
# ---------------------------------------------------------------------------


def test_v1_known_multiplications() -> None:
    for vector_id in ("V1-GF-MUL-57-83", "V1-GF-MUL-57-13"):
        payload = _vector(vector_id).payload
        result = gf_mul(payload["a"], payload["b"])
        assert result == payload["expected"], vector_id
        assert gf_mul(payload["b"], payload["a"]) == payload["expected"]


def test_v1_known_inverses() -> None:
    for value, expected in _vector("V1-GF-INV").payload["values"]:
        assert gf_inv(value) == expected, value


def test_v1_every_nonzero_element_has_inverse() -> None:
    assert gf_inv(0) == 0
    for value in range(1, 256):
        inverse = gf_inv(value)
        assert 1 <= inverse <= 255
        assert gf_mul(value, inverse) == 1


# ---------------------------------------------------------------------------
# V2 — exhaustive and brute-force reference checks
# ---------------------------------------------------------------------------


def test_v2_all_65536_products_match_polynomial_reference() -> None:
    for a in range(256):
        for b in range(256):
            assert gf_mul(a, b) == _reference_gf_mul(a, b), (a, b)


def test_v2_inverses_match_brute_force_reference() -> None:
    for value in range(256):
        assert gf_inv(value) == _reference_inverse(value), value


def test_v2_commutativity_exhaustive() -> None:
    for a in range(256):
        for b in range(256):
            assert gf_mul(a, b) == gf_mul(b, a), (a, b)


# ---------------------------------------------------------------------------
# V3 — field properties
# ---------------------------------------------------------------------------


def test_v3_multiplicative_identities() -> None:
    for value in range(256):
        assert gf_mul(value, 0) == 0
        assert gf_mul(0, value) == 0
        assert gf_mul(value, 1) == value
        assert gf_mul(1, value) == value


def test_v3_inverse_involution() -> None:
    for value in range(1, 256):
        assert gf_inv(gf_inv(value)) == value


def test_v3_associativity_random_1000() -> None:
    for _ in range(1000):
        a = secrets.randbelow(256)
        b = secrets.randbelow(256)
        c = secrets.randbelow(256)
        assert gf_mul(gf_mul(a, b), c) == gf_mul(a, gf_mul(b, c)), (a, b, c)


def test_v3_distributivity_random_1000() -> None:
    for _ in range(1000):
        a = secrets.randbelow(256)
        b = secrets.randbelow(256)
        c = secrets.randbelow(256)
        assert gf_mul(a, b ^ c) == gf_mul(a, b) ^ gf_mul(a, c), (a, b, c)


def test_v3_result_is_always_a_byte() -> None:
    for a in range(256):
        for b in range(0, 256, 17):
            assert 0 <= gf_mul(a, b) <= 0xFF


# ---------------------------------------------------------------------------
# V4 — invalid inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        lambda: gf_mul("1", 2),
        lambda: gf_mul(1, "2"),
        lambda: gf_mul(1.0, 2),
        lambda: gf_mul(True, 2),
        lambda: gf_mul(1, False),
        lambda: gf_inv("1"),
        lambda: gf_inv(None),
        lambda: gf_inv(True),
    ],
)
def test_v4_non_integers_raise_type_error(call) -> None:
    with pytest.raises(TypeError):
        call()


@pytest.mark.parametrize(
    "call",
    [
        lambda: gf_mul(-1, 2),
        lambda: gf_mul(1, 256),
        lambda: gf_mul(0x100, 0),
        lambda: gf_inv(-1),
        lambda: gf_inv(256),
    ],
)
def test_v4_out_of_range_raises_value_error(call) -> None:
    with pytest.raises(ValueError):
        call()
