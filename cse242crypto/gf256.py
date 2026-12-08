"""GF(2**8) arithmetic used by AES.

The field is GF(2**8) with the irreducible polynomial

    m(x) = x**8 + x**4 + x**3 + x + 1   (0x11B)

as specified by FIPS 197, Section 4.2.  Addition is XOR; multiplication is
shift-and-add ("xtime") with reduction by 0x11B.

Only integer arithmetic and the standard library are used here: there is no
``pow``, ``math`` or reference crypto library.
"""

from __future__ import annotations

_REDUCTION = 0x1B  # low byte of x**8 + x**4 + x**3 + x + 1 (0x11B)
_MAX_ELEMENT = 0xFF


def _require_element(value: object, name: str) -> int:
    """Validate a field element: an int in ``[0, 255]``.

    ``bool`` is rejected even though it subclasses ``int``, so ``True`` cannot
    silently stand in for the field element 1.
    """

    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int in [0, 255]")
    if not 0 <= value <= _MAX_ELEMENT:
        raise ValueError(f"{name} must be in [0, 255], got {value}")
    return value


def gf_mul(a: int, b: int) -> int:
    """Multiply two GF(2**8) elements.

    FIPS 197 Section 4.2.1: shift-and-add multiplication, reducing modulo
    0x11B whenever the running product would exceed degree 7.
    """

    a = _require_element(a, "a")
    b = _require_element(b, "b")

    product = 0
    while b:
        if b & 1:
            product ^= a
        carry = a & 0x80
        a = (a << 1) & _MAX_ELEMENT
        if carry:
            a ^= _REDUCTION
        b >>= 1
    return product


def gf_inv(a: int) -> int:
    """Return the multiplicative inverse of *a* in GF(2**8).

    The inverse is ``a**254`` because the multiplicative group has order 255
    and ``a * a**254 = a**255 = 1`` for every nonzero ``a`` (FIPS 197,
    Section 4.2).  ``gf_inv(0)`` is defined as 0, matching the AES S-box
    construction.

    Exponentiation is square-and-multiply using :func:`gf_mul`; the built-in
    ``pow`` is deliberately not used.
    """

    a = _require_element(a, "a")
    if a == 0:
        return 0

    result = 1
    base = a
    exponent = 254
    while exponent:
        if exponent & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        exponent >>= 1
    return result
