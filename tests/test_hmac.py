"""V1–V4 tests for HMAC-SHA256 (C4, RFC 2104 / RFC 4231).

V1: RFC 4231 test cases 1, 2, 3, 4, 6 and 7.
V2: 1000 random key/message pairs cross-checked against ``hmac``.
V3: incremental HMAC equivalence and digest idempotence.
V4: empty key/message, the 64/65-byte key boundary, bytes-like handling and
    type errors.
"""

from __future__ import annotations

import hashlib
import hmac as reference_hmac
import secrets

import pytest

from cse242crypto.mac import HMAC, hmac_sha256
from vectors import VECTORS, Vector


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _pattern(length: int) -> bytes:
    return bytes((index * 53 + 7) & 0xFF for index in range(length))


def _reference(key: bytes, message: bytes) -> bytes:
    return reference_hmac.new(key, message, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# V1 — RFC 4231
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector_id",
    [
        "V1-HMAC-RFC4231-1",
        "V1-HMAC-RFC4231-2",
        "V1-HMAC-RFC4231-3",
        "V1-HMAC-RFC4231-4",
        "V1-HMAC-RFC4231-6",
        "V1-HMAC-RFC4231-7",
    ],
)
def test_v1_hmac_rfc4231_vectors(vector_id: str) -> None:
    payload = _vector(vector_id).payload
    key = bytes.fromhex(str(payload["key"]))
    message = bytes.fromhex(str(payload["message"]))
    expected = bytes.fromhex(str(payload["digest"]))

    assert hmac_sha256(key, message) == expected
    assert len(expected) == 32


def test_v1_rfc4231_cases_6_and_7_use_long_keys() -> None:
    for vector_id in ("V1-HMAC-RFC4231-6", "V1-HMAC-RFC4231-7"):
        payload = _vector(vector_id).payload
        assert len(bytes.fromhex(str(payload["key"]))) > 64


# ---------------------------------------------------------------------------
# V2 — random cross-checks against the standard library
# ---------------------------------------------------------------------------


def test_v2_random_1000_key_message_pairs_match_hmac() -> None:
    for _ in range(1000):
        key = secrets.token_bytes(secrets.randbelow(201))
        message = secrets.token_bytes(secrets.randbelow(1001))
        assert hmac_sha256(key, message) == _reference(key, message)


def test_v2_long_key_hashing_path_matches_hmac() -> None:
    for _ in range(100):
        key = secrets.token_bytes(65 + secrets.randbelow(200))
        message = secrets.token_bytes(secrets.randbelow(500))
        assert hmac_sha256(key, message) == _reference(key, message)


# ---------------------------------------------------------------------------
# V3 — incremental behaviour
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chunk", [1, 7, 31, 63, 64, 65, 127, 128])
def test_v3_incremental_update_matches_one_shot(chunk: int) -> None:
    key = _pattern(32)
    message = _pattern(1000)

    mac = HMAC(key)
    for offset in range(0, len(message), chunk):
        mac.update(message[offset : offset + chunk])

    assert mac.digest() == hmac_sha256(key, message)


def test_v3_digest_is_idempotent_and_does_not_consume_state() -> None:
    mac = HMAC(b"key")
    mac.update(b"message")

    first = mac.digest()
    second = mac.digest()

    assert first == second == _reference(b"key", b"message")


def test_v3_update_after_digest_continues_from_the_same_state() -> None:
    mac = HMAC(b"key")
    mac.update(b"first")
    assert mac.digest() == _reference(b"key", b"first")

    mac.update(b"second")
    assert mac.digest() == _reference(b"key", b"firstsecond")


def test_v3_empty_update_is_a_no_op() -> None:
    mac = HMAC(b"key")
    mac.update(b"")
    mac.update(b"message")
    mac.update(b"")

    assert mac.digest() == _reference(b"key", b"message")


# ---------------------------------------------------------------------------
# V4 — edge cases and input validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key_length", [0, 1, 32, 63, 64, 65, 131])
@pytest.mark.parametrize("message_length", [0, 1, 63, 64, 65, 1000])
def test_v4_key_and_message_length_boundaries(
    key_length: int, message_length: int
) -> None:
    key = _pattern(key_length)
    message = _pattern(message_length)

    assert hmac_sha256(key, message) == _reference(key, message)


def test_v4_digest_is_always_32_bytes() -> None:
    for key_length in (0, 1, 64, 65):
        digest = hmac_sha256(_pattern(key_length), _pattern(10))
        assert isinstance(digest, bytes)
        assert len(digest) == 32


def test_v4_accepts_bytes_like_without_mutating_input() -> None:
    key = bytearray(b"key")
    key_view = memoryview(b"key")
    message = bytearray(b"message")
    message_view = memoryview(b"message")
    expected = _reference(b"key", b"message")

    assert hmac_sha256(key, message) == expected
    assert hmac_sha256(key_view, message_view) == expected

    mac = HMAC(key)
    mac.update(message)
    assert mac.digest() == expected
    assert key == bytearray(b"key")
    assert message == bytearray(b"message")


@pytest.mark.parametrize("value", ["key", 123, None, [1, 2, 3], object()])
def test_v4_hmac_rejects_non_bytes_like_key(value: object) -> None:
    with pytest.raises(TypeError):
        hmac_sha256(value, b"message")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HMAC(value)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["message", 123, None, [1, 2, 3], object()])
def test_v4_hmac_rejects_non_bytes_like_message(value: object) -> None:
    with pytest.raises(TypeError):
        hmac_sha256(b"key", value)  # type: ignore[arg-type]

    mac = HMAC(b"key")
    with pytest.raises(TypeError):
        mac.update(value)  # type: ignore[arg-type]
