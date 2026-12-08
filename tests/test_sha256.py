"""V1–V4 tests for SHA-256 (C4, FIPS 180-4).

V1: the FIPS 180-4 / NIST example messages (empty, "abc", 56-byte, 112-byte
    and 1,000,000 x "a").
V2: 1000 random messages cross-checked against ``hashlib`` and incremental
    chunking checked against the one-shot API.
V3: incremental equivalence, idempotent ``digest()`` and update-after-digest.
V4: padding boundaries, empty input, bytes-like handling and type errors.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Mapping

import pytest

from cse242crypto.sha256 import SHA256, sha256
from vectors import VECTORS, Vector


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _message(payload: Mapping[str, object]) -> bytes:
    if "message" in payload:
        return bytes.fromhex(str(payload["message"]))
    byte = bytes.fromhex(str(payload["message_byte"]))
    return byte * int(payload["message_repeat"])


def _pattern(length: int) -> bytes:
    """Deterministic, reproducible byte pattern for edge-case tests."""

    return bytes((index * 37 + 11) & 0xFF for index in range(length))


# ---------------------------------------------------------------------------
# V1 — official SHA-256 examples
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector_id",
    [
        "V1-SHA256-EMPTY",
        "V1-SHA256-ABC",
        "V1-SHA256-56BYTE",
        "V1-SHA256-112BYTE",
        "V1-SHA256-MILLION-A",
    ],
)
def test_v1_sha256_official_vectors(vector_id: str) -> None:
    vector = _vector(vector_id)
    message = _message(vector.payload)
    expected = bytes.fromhex(str(vector.payload["digest"]))

    assert sha256(message) == expected
    assert len(expected) == 32


def test_v1_sha256_empty_message_anchor() -> None:
    assert sha256(b"").hex() == (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )


# ---------------------------------------------------------------------------
# V2 — random cross-checks against hashlib
# ---------------------------------------------------------------------------


def test_v2_random_1000_messages_match_hashlib() -> None:
    for _ in range(1000):
        message = secrets.token_bytes(secrets.randbelow(1001))
        assert sha256(message) == hashlib.sha256(message).digest()


def test_v2_incremental_random_chunks_match_hashlib() -> None:
    for _ in range(100):
        message = secrets.token_bytes(secrets.randbelow(5000))
        hasher = SHA256()

        offset = 0
        while offset < len(message):
            size = 1 + secrets.randbelow(97)
            hasher.update(message[offset : offset + size])
            offset += size

        assert hasher.digest() == hashlib.sha256(message).digest()


# ---------------------------------------------------------------------------
# V3 — incremental behaviour
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chunk", [1, 7, 31, 63, 64, 65, 127, 128])
def test_v3_incremental_update_matches_one_shot(chunk: int) -> None:
    message = _pattern(1000)
    hasher = SHA256()
    for offset in range(0, len(message), chunk):
        hasher.update(message[offset : offset + chunk])

    assert hasher.digest() == sha256(message)


def test_v3_digest_is_idempotent_and_does_not_consume_state() -> None:
    hasher = SHA256()
    hasher.update(b"abc")

    first = hasher.digest()
    second = hasher.digest()

    assert first == second == hashlib.sha256(b"abc").digest()


def test_v3_update_after_digest_continues_from_the_same_state() -> None:
    hasher = SHA256()
    hasher.update(b"abc")
    assert hasher.digest() == hashlib.sha256(b"abc").digest()

    hasher.update(b"def")
    assert hasher.digest() == hashlib.sha256(b"abcdef").digest()


def test_v3_empty_update_is_a_no_op() -> None:
    hasher = SHA256()
    hasher.update(b"")
    hasher.update(b"abc")
    hasher.update(b"")

    assert hasher.digest() == hashlib.sha256(b"abc").digest()


# ---------------------------------------------------------------------------
# V4 — padding boundaries and input validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "length", [0, 1, 2, 54, 55, 56, 57, 63, 64, 65, 118, 119, 120, 127, 128, 129]
)
def test_v4_padding_boundary_lengths_match_hashlib(length: int) -> None:
    message = _pattern(length)
    assert sha256(message) == hashlib.sha256(message).digest()


def test_v4_digest_is_always_32_bytes() -> None:
    for length in (0, 1, 16, 55, 56, 64, 1000):
        digest = sha256(_pattern(length))
        assert isinstance(digest, bytes)
        assert len(digest) == 32


def test_v4_accepts_bytes_like_without_mutating_input() -> None:
    data = bytearray(b"abc")
    view = memoryview(b"abc")
    expected = hashlib.sha256(b"abc").digest()

    assert sha256(data) == expected
    assert sha256(view) == expected
    assert data == bytearray(b"abc")

    hasher = SHA256()
    hasher.update(data)
    hasher.update(view)
    assert hasher.digest() == hashlib.sha256(b"abcabc").digest()
    assert data == bytearray(b"abc")


@pytest.mark.parametrize("value", ["abc", 123, None, [1, 2, 3], object()])
def test_v4_sha256_rejects_non_bytes_like(value: object) -> None:
    with pytest.raises(TypeError):
        sha256(value)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["abc", 123, None, [1, 2, 3], object()])
def test_v4_incremental_update_rejects_non_bytes_like(value: object) -> None:
    hasher = SHA256()
    with pytest.raises(TypeError):
        hasher.update(value)  # type: ignore[arg-type]
