"""RSA (C5): key generation, raw RSA and PKCS#1 v1.5 signatures.

Implemented from scratch with Python integers and the project's own number
theory and SHA-256 modules.  There is no ``pow``, ``math``, ``random``,
``hashlib`` or reference cryptographic library in this module.

References:

* RFC 8017 Section 3.1: RSA primitives.
* RFC 8017 Sections 5.1.1 and 5.1.2: RSA key generation, including the CRT
  parameters ``dp = d mod (p-1)``, ``dq = d mod (q-1)`` and
  ``qInv = q**-1 mod p``.
* RFC 8017 Sections 5.2.1 and 5.2.2: RSAEP and RSADP (raw encryption and
  decryption).  Decryption uses Garner's CRT recombination
  ``m = m2 + h*q`` with ``h = qInv*(m1 - m2) mod p``.
* RFC 8017 Sections 8.2 and 9.2: RSASSA-PKCS1-v1_5 and EMSA-PKCS1-v1_5.
* RFC 8017 Appendix B.1: the SHA-256 ``DigestInfo`` DER encoding.

Security note: raw RSA is deterministic and multiplicative; it is included
only because the course API requires it.  PKCS#1 v1.5 signatures are
deterministic and are not a modern replacement for RSA-PSS.  See
``docs/DECISIONS.md`` for the full list of caveats.

``secrets.compare_digest`` (an allowed import in AGENTS.md section 1) performs
the fixed-width signature comparison, so verification does not exit early on
the first differing byte.
"""

from __future__ import annotations

import secrets
from typing import NamedTuple

from .numtheory import egcd, gen_prime, modinv, modexp
from .sha256 import sha256

__all__ = [
    "MAX_KEYGEN_ATTEMPTS",
    "PrivateKey",
    "PublicKey",
    "decrypt",
    "encrypt",
    "generate_keypair",
    "sign",
    "sign_digest",
    "verify",
    "verify_digest",
]

# A key-generation attempt is one (p, q) pair.  A pathological ``e`` or a
# broken random source must not loop forever.
MAX_KEYGEN_ATTEMPTS = 100

# RFC 8017 Section 9.2 and Appendix B.1: the DER encoding of
#   DigestInfo ::= SEQUENCE {
#       digestAlgorithm AlgorithmIdentifier,  -- id-sha256, NULL parameters
#       digest          OCTET STRING
#   }
# The prefix stops immediately before the 32-byte digest.  It is 19 bytes,
# so tLen = 19 + 32 = 51 bytes.
_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)
_DIGEST_BYTES = 32
_T_LEN = len(_DIGEST_INFO_PREFIX) + _DIGEST_BYTES
# RFC 8017 Section 9.2 requires the padding string PS to be at least 8 bytes:
# EM = 0x00 || 0x01 || PS || 0x00 || T, so k >= tLen + 11.
_MIN_MODULUS_BYTES = _T_LEN + 11


class PublicKey(NamedTuple):
    """RSA public key ``(n, e)`` as an immutable tuple.

    The named tuple also supports plain tuple unpacking: ``n, e = public``.
    """

    n: int
    e: int


class PrivateKey(NamedTuple):
    """RSA private key ``(n, d, p, q, dp, dq, qinv)``.

    The fields follow RFC 8017 Section 3.2: ``dp = d mod (p-1)``,
    ``dq = d mod (q-1)`` and ``qinv = q**-1 mod p``.  Plain tuple unpacking
    works: ``n, d, p, q, dp, dq, qinv = private``.
    """

    n: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int


def _require_int(value: object, name: str) -> int:
    """Return *value* as an int or raise ``TypeError``.

    ``bool`` is rejected even though it subclasses ``int``: passing ``True``
    as a key component or message would hide a call-site mistake.
    """

    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    return value


def _as_bytes_like(value: object, name: str) -> bytes:
    """Convert a bytes-like object to ``bytes``, or raise ``TypeError``."""

    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes, bytearray or memoryview")


def _key_bytes(modulus: int) -> int:
    """Return the byte length ``k = ceil(log256(n))`` of the modulus."""

    return (modulus.bit_length() + 7) // 8


def _validate_public(public: object) -> tuple[int, int]:
    """Validate a public key: two ints with ``n >= 2`` and ``e >= 3``."""

    try:
        n, e = public  # type: ignore[misc]
    except TypeError:
        raise TypeError("public key must be a (n, e) pair") from None
    except ValueError:
        raise ValueError(
            "public key must have exactly two components (n, e)"
        ) from None

    n = _require_int(n, "n")
    e = _require_int(e, "e")
    if n < 2:
        raise ValueError("n must be >= 2")
    if e < 3:
        raise ValueError("e must be >= 3")
    return n, e


def _validate_private(
    private: object,
) -> tuple[int, int, int, int, int, int, int]:
    """Validate the shape and internal consistency of a private key.

    This is a cheap structural check, not a primality test: it verifies the
    tuple length and types, ``n = p*q``, and the three CRT relations.  It
    deliberately does not require ``e`` (which is absent from the tuple), so
    the private exponent relation ``e*d = 1 mod lambda(n)`` cannot be checked
    here.
    """

    try:
        n, d, p, q, dp, dq, qinv = private  # type: ignore[misc]
    except TypeError:
        raise TypeError(
            "private key must be a 7-tuple (n, d, p, q, dp, dq, qinv)"
        ) from None
    except ValueError:
        raise ValueError(
            "private key must have exactly seven components "
            "(n, d, p, q, dp, dq, qinv)"
        ) from None

    n = _require_int(n, "n")
    d = _require_int(d, "d")
    p = _require_int(p, "p")
    q = _require_int(q, "q")
    dp = _require_int(dp, "dp")
    dq = _require_int(dq, "dq")
    qinv = _require_int(qinv, "qinv")

    if n < 2:
        raise ValueError("n must be >= 2")
    if p < 2 or q < 2:
        raise ValueError("p and q must be >= 2")
    if p == q:
        raise ValueError("p and q must be distinct")
    if n != p * q:
        raise ValueError("n must equal p * q")
    if d < 1:
        raise ValueError("d must be >= 1")
    if dp != d % (p - 1):
        raise ValueError("dp must equal d mod (p - 1)")
    if dq != d % (q - 1):
        raise ValueError("dq must equal d mod (q - 1)")
    if (qinv * q) % p != 1:
        raise ValueError("qinv must be the inverse of q modulo p")

    return n, d, p, q, dp, dq, qinv


def _crt_private(
    value: int, key: tuple[int, int, int, int, int, int, int]
) -> int:
    """Apply RSA decryption with Garner's CRT recombination.

    RFC 8017 Section 5.1.2 defines the CRT parameters.  Garner's formula is

        m1 = c**dp mod p
        m2 = c**dq mod q
        h  = qInv*(m1 - m2) mod p
        m  = m2 + h*q

    and is much faster than a single exponentiation with ``d``.
    """

    n, _d, p, q, dp, dq, qinv = key
    m1 = modexp(value, dp, p)
    m2 = modexp(value, dq, q)
    h = (qinv * (m1 - m2)) % p
    return m2 + h * q


def _emsa_pkcs1_v15_encode(
    digest: bytes, k: int, prefix: bytes = _DIGEST_INFO_PREFIX
) -> bytes:
    """Build the EMSA-PKCS1-v1_5 encoded message (RFC 8017 Section 9.2).

    ``EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo || digest`` with
    ``PS = 0xFF...FF`` of length ``k - tLen - 3``.  The standard requires at
    least 8 padding bytes, hence ``k >= tLen + 11``.
    """

    t = prefix + digest
    if k < len(t) + 11:
        raise ValueError(
            "RSA modulus is too small for EMSA-PKCS1-v1_5/SHA-256 "
            f"(need at least {len(t) + 11} bytes, got {k})"
        )
    padding = b"\xff" * (k - len(t) - 3)
    return b"\x00\x01" + padding + b"\x00" + t


def generate_keypair(
    bits: int = 2048, e: int = 65537
) -> tuple[PublicKey, PrivateKey]:
    """Generate an RSA key pair with a modulus of exactly *bits* bits.

    ``p`` has ``bits // 2`` bits and ``q`` has the remaining bits, so odd
    ``bits`` values are supported.  ``gen_prime`` sets the top two bits of
    each prime, which guarantees that ``n = p*q`` has exactly ``bits`` bits.

    The private exponent uses the Carmichael form from RFC 8017:
    ``d = e**-1 mod lcm(p-1, q-1)``.  Raises ``ValueError`` for invalid
    arguments and ``RuntimeError`` after ``MAX_KEYGEN_ATTEMPTS`` failed
    attempts.
    """

    bits = _require_int(bits, "bits")
    e = _require_int(e, "e")

    if bits < 512:
        raise ValueError("bits must be >= 512")
    if e < 3:
        raise ValueError("e must be >= 3")
    if e % 2 == 0:
        raise ValueError("e must be odd")
    if e >= (1 << (bits - 1)):
        raise ValueError("e must be smaller than 2**(bits - 1)")

    p_bits = bits // 2
    q_bits = bits - p_bits

    for _ in range(MAX_KEYGEN_ATTEMPTS):
        p = gen_prime(p_bits)
        q = gen_prime(q_bits)
        if p == q:
            continue

        n = p * q
        if n.bit_length() != bits:
            # gen_prime sets the top two bits of every prime, so p*q always
            # has exactly ``bits`` bits.  Reaching this branch means the
            # generator is broken; failing loudly beats 100 silent retries.
            raise RuntimeError(
                f"internal error: p*q has {n.bit_length()} bits, expected "
                f"{bits}; gen_prime did not set the top two bits"
            )

        if egcd(e, p - 1)[0] != 1 or egcd(e, q - 1)[0] != 1:
            continue

        # RFC 8017 Section 3.2: lambda(n) = lcm(p-1, q-1), computed with the
        # project's egcd instead of math.gcd.
        lam = (p - 1) // egcd(p - 1, q - 1)[0] * (q - 1)
        d = modinv(e, lam)

        private = PrivateKey(
            n,
            d,
            p,
            q,
            d % (p - 1),
            d % (q - 1),
            modinv(q, p),
        )
        return PublicKey(n, e), private

    raise RuntimeError("could not generate a valid RSA key")


def encrypt(m: int, public: PublicKey) -> int:
    """Return the raw RSA encryption ``m**e mod n`` (RFC 8017 Section 5.2.1).

    ``m`` must be an integer in ``[0, n)``.  This is textbook RSA: it is
    deterministic and not suitable for confidential data without a proper
    padding scheme.
    """

    n, e = _validate_public(public)
    m = _require_int(m, "m")
    if not 0 <= m < n:
        raise ValueError("message representative must be in [0, n)")
    return modexp(m, e, n)


def decrypt(c: int, private: PrivateKey) -> int:
    """Return the raw RSA decryption ``c**d mod n`` using CRT.

    ``c`` must be an integer in ``[0, n)``.  The private key is checked for
    structural consistency first; no CRT fault check is possible because the
    private tuple does not contain ``e``.
    """

    key = _validate_private(private)
    n = key[0]
    c = _require_int(c, "c")
    if not 0 <= c < n:
        raise ValueError("ciphertext representative must be in [0, n)")
    return _crt_private(c, key)


def sign(message: bytes, private: PrivateKey) -> bytes:
    """Sign a message with RSASSA-PKCS1-v1_5 and SHA-256.

    The message is hashed with the project's SHA-256 and the 32-byte digest is
    passed to :func:`sign_digest`.  The result is exactly ``k`` bytes, with
    leading zero bytes preserved.
    """

    return sign_digest(sha256(message), private)


def verify(message: bytes, signature: bytes, public: PublicKey) -> bool:
    """Verify a PKCS#1 v1.5 SHA-256 signature.

    Returns ``False`` for any malformed or incorrect signature.  The cheap
    public checks (key shape, modulus size, signature length, ``s < n``) run
    *before* the message is hashed, so a malformed signature cannot force a
    large hash of an attacker-supplied message.  The message type is checked
    first, so a non bytes-like message still raises ``TypeError`` regardless
    of the signature.
    """

    n = _validate_public(public)[0]
    msg = _as_bytes_like(message, "message")
    sig = _as_bytes_like(signature, "signature")
    k = _key_bytes(n)
    if k < _MIN_MODULUS_BYTES or len(sig) != k:
        return False
    if int.from_bytes(sig, "big") >= n:
        return False
    return verify_digest(sha256(msg), sig, public)


def sign_digest(digest32: bytes, private: PrivateKey) -> bytes:
    """Sign an already-computed 32-byte SHA-256 digest.

    This is the streaming-friendly entry point used by the file tool: SHA-256
    can be fed in chunks, and the resulting digest is signed without hashing
    again.  ``digest32`` must be exactly 32 bytes.
    """

    key = _validate_private(private)
    digest = _as_bytes_like(digest32, "digest")
    if len(digest) != _DIGEST_BYTES:
        raise ValueError(f"digest must be exactly {_DIGEST_BYTES} bytes")

    k = _key_bytes(key[0])
    em = _emsa_pkcs1_v15_encode(digest, k)
    signature = _crt_private(int.from_bytes(em, "big"), key)
    # to_bytes preserves leading zero bytes, so the signature always has
    # exactly k bytes (RFC 8017 Section 8.2).
    return signature.to_bytes(k, "big")


def verify_digest(
    digest32: bytes, signature: bytes, public: PublicKey
) -> bool:
    """Verify a PKCS#1 v1.5 signature over an already-computed digest.

    The encoded message is rebuilt from first principles and the whole ``k``
    bytes are compared in constant time; the signature is never parsed.  A
    bad signature (wrong length, all-zero, ``s >= n``, or a non-canonical
    encoding) returns ``False`` and never raises.

    Caller errors still raise: a non-bytes-like signature raises
    ``TypeError`` and a digest whose length is not 32 bytes raises
    ``ValueError``.
    """

    n, e = _validate_public(public)
    digest = _as_bytes_like(digest32, "digest")
    if len(digest) != _DIGEST_BYTES:
        raise ValueError(f"digest must be exactly {_DIGEST_BYTES} bytes")

    k = _key_bytes(n)
    if k < _MIN_MODULUS_BYTES:
        # The key is too small to hold a valid SHA-256 DigestInfo.
        return False

    sig = _as_bytes_like(signature, "signature")
    if len(sig) != k:
        return False

    s = int.from_bytes(sig, "big")
    if s >= n:
        return False

    recovered = modexp(s, e, n).to_bytes(k, "big")
    expected = _emsa_pkcs1_v15_encode(digest, k)
    # Both buffers are exactly k bytes; compare_digest visits every byte
    # regardless of where they differ (and returns False on a length mismatch).
    return secrets.compare_digest(recovered, expected)
