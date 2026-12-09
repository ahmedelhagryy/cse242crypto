"""RSA (C5) — API stub.

This stub exists only so the P5 tests can be written and run before the
implementation.  Every operation raises ``NotImplementedError``.
"""

from __future__ import annotations

from typing import NamedTuple

from .numtheory import egcd, gen_prime, modinv, modexp
from .sha256 import sha256

MAX_KEYGEN_ATTEMPTS = 100


class PublicKey(NamedTuple):
    """RSA public key ``(n, e)``."""

    n: int
    e: int


class PrivateKey(NamedTuple):
    """RSA private key ``(n, d, p, q, dp, dq, qinv)``."""

    n: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int


def generate_keypair(
    bits: int = 2048, e: int = 65537
) -> tuple[PublicKey, PrivateKey]:
    raise NotImplementedError("generate_keypair is not implemented yet (P5 stub)")


def encrypt(m: int, public: PublicKey) -> int:
    raise NotImplementedError("encrypt is not implemented yet (P5 stub)")


def decrypt(c: int, private: PrivateKey) -> int:
    raise NotImplementedError("decrypt is not implemented yet (P5 stub)")


def sign(message: bytes, private: PrivateKey) -> bytes:
    raise NotImplementedError("sign is not implemented yet (P5 stub)")


def verify(message: bytes, signature: bytes, public: PublicKey) -> bool:
    raise NotImplementedError("verify is not implemented yet (P5 stub)")


def sign_digest(digest32: bytes, private: PrivateKey) -> bytes:
    raise NotImplementedError("sign_digest is not implemented yet (P5 stub)")


def verify_digest(
    digest32: bytes, signature: bytes, public: PublicKey
) -> bool:
    raise NotImplementedError("verify_digest is not implemented yet (P5 stub)")
