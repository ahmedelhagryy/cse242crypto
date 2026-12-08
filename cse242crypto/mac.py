"""HMAC-SHA256 (RFC 2104).

RFC 2104 Section 2 defines

    HMAC(K, text) = H((K' xor opad) || H((K' xor ipad) || text))

where ``H`` is SHA-256, the block size is 64 bytes, ``ipad`` is the byte
``0x36`` repeated, ``opad`` is ``0x5c`` repeated, and ``K'`` is the key hashed
with SHA-256 first when it is longer than one block.

Only the SHA-256 implementation in this package is used; there is no
``hmac``, ``hashlib`` or reference crypto library in this module.
"""

from __future__ import annotations

from .sha256 import SHA256, sha256

_BLOCK_BYTES = 64
_IPAD = 0x36
_OPAD = 0x5C


def _as_bytes_like(value: object, name: str) -> bytes:
    """Convert a bytes-like object to ``bytes``, or raise ``TypeError``."""

    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes, bytearray or memoryview")


def _normalise_key(key: object) -> bytes:
    """Return the RFC 2104 block-sized key.

    RFC 2104 Section 2: if the key is longer than the 64-byte block size it is
    replaced by ``H(key)``; either way it is then zero-padded to 64 bytes.
    """

    key_bytes = _as_bytes_like(key, "key")
    if len(key_bytes) > _BLOCK_BYTES:
        key_bytes = sha256(key_bytes)
    return key_bytes + b"\x00" * (_BLOCK_BYTES - len(key_bytes))


class HMAC:
    """Incremental HMAC-SHA256.

    ``update`` may be called any number of times.  ``digest`` returns the
    32-byte tag and does not consume or mutate the state, so it can be called
    repeatedly and the object can keep receiving message bytes afterwards.
    """

    def __init__(self, key: bytes) -> None:
        key_block = _normalise_key(key)
        self._outer_key = bytes(value ^ _OPAD for value in key_block)

        self._inner = SHA256()
        self._inner.update(bytes(value ^ _IPAD for value in key_block))

    def update(self, message: bytes) -> None:
        """Append *message* to the authenticated message."""

        self._inner.update(_as_bytes_like(message, "message"))

    def digest(self) -> bytes:
        """Return the 32-byte HMAC-SHA256 tag.

        A fresh outer hasher is created for each call, so ``digest`` does not
        consume the object's state.  This mirrors the behaviour of the
        standard library's incremental HMAC objects.
        """

        inner_digest = self._inner.digest()

        outer = SHA256()
        outer.update(self._outer_key)
        outer.update(inner_digest)
        return outer.digest()


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag of *message* under *key*."""

    mac = HMAC(key)
    mac.update(message)
    return mac.digest()
