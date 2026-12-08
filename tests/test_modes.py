"""V1–V4 tests for PKCS#7 padding, CBC and CTR (C3).

V1: SP 800-38A Appendix F.2 (CBC-AES128) and F.5 (CTR-AES128), plus derived
    RFC 5652 PKCS#7 examples.
V2: random inputs cross-checked against pycryptodome (CBC + PKCS#7) and
    ``cryptography`` (CTR).
V3: decrypt(encrypt(x)) == x for random lengths, including 0..1000 bytes.
V4: empty messages, block boundaries, invalid padding, tampering and wrong
    key/nonce lengths.
"""

from __future__ import annotations

import secrets

import pytest
from Crypto.Cipher import AES as ReferenceAES
from Crypto.Util.Padding import pad as reference_pad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers import modes as reference_modes

from cse242crypto.modes import (
    _cbc_raw_decrypt,
    _cbc_raw_encrypt,
    _ctr_xcrypt,
    cbc_decrypt,
    cbc_encrypt,
    ctr_crypt,
    pkcs7_pad,
    pkcs7_unpad,
)
from vectors import VECTORS, Vector


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _reference_ctr(key: bytes, nonce8: bytes, data: bytes) -> bytes:
    """CTR reference: nonce8 || 0 as a full 128-bit big-endian counter."""

    encryptor = Cipher(
        algorithms.AES(key),
        reference_modes.CTR(nonce8 + b"\x00" * 8),
    ).encryptor()
    return encryptor.update(data) + encryptor.finalize()


# ---------------------------------------------------------------------------
# V1 — PKCS#7
# ---------------------------------------------------------------------------


def test_v1_pkcs7_examples() -> None:
    payload = _vector("V1-PKCS7-RFC5652").payload
    block = payload["block"]
    for data_hex, padded_hex in payload["examples"]:
        data = bytes.fromhex(data_hex)
        padded = bytes.fromhex(padded_hex)
        assert pkcs7_pad(data, block) == padded
        assert pkcs7_unpad(padded, block) == data


@pytest.mark.parametrize(
    "length", [0, 1, 2, 15, 16, 17, 31, 32, 33, 55, 56, 64, 255, 256]
)
def test_v1_pkcs7_roundtrip_all_lengths(length: int) -> None:
    data = bytes((index * 37 + 11) & 0xFF for index in range(length))
    padded = pkcs7_pad(data)
    assert len(padded) > len(data)
    assert len(padded) % 16 == 0
    assert pkcs7_unpad(padded) == data


@pytest.mark.parametrize("block", [1, 2, 7, 8, 16, 255])
def test_v1_pkcs7_custom_block_sizes(block: int) -> None:
    for data in (b"", b"a", b"abc", b"a" * (block - 1), b"a" * block):
        padded = pkcs7_pad(data, block)
        assert len(padded) % block == 0
        assert len(padded) == len(data) + block - (len(data) % block)
        assert pkcs7_unpad(padded, block) == data


# ---------------------------------------------------------------------------
# V1 — SP 800-38A CBC and CTR
# ---------------------------------------------------------------------------


def test_v1_cbc_sp800_38a_raw_encrypt_and_decrypt() -> None:
    payload = _vector("V1-CBC-SP800-38A-F2").payload
    key = bytes.fromhex(payload["key"])
    iv = bytes.fromhex(payload["iv"])
    plaintext = bytes.fromhex(payload["plaintext"])
    ciphertext = bytes.fromhex(payload["ciphertext"])

    assert _cbc_raw_encrypt(key, iv, plaintext) == ciphertext
    assert _cbc_raw_decrypt(key, iv, ciphertext) == plaintext


def test_v1_cbc_sp800_38a_with_padding_prefix() -> None:
    payload = _vector("V1-CBC-SP800-38A-F2").payload
    key = bytes.fromhex(payload["key"])
    iv = bytes.fromhex(payload["iv"])
    plaintext = bytes.fromhex(payload["plaintext"])
    ciphertext = bytes.fromhex(payload["ciphertext"])

    padded_ciphertext = cbc_encrypt(key, iv, plaintext)

    # Padding only appends a block, so the first 64 bytes are the raw vector.
    assert padded_ciphertext[: len(ciphertext)] == ciphertext
    assert len(padded_ciphertext) == len(plaintext) + 16
    assert cbc_decrypt(key, iv, padded_ciphertext) == plaintext


def test_v1_ctr_sp800_38a_raw_encrypt_and_decrypt() -> None:
    payload = _vector("V1-CTR-SP800-38A-F5").payload
    key = bytes.fromhex(payload["key"])
    counter_block = bytes.fromhex(payload["counter_block"])
    plaintext = bytes.fromhex(payload["plaintext"])
    ciphertext = bytes.fromhex(payload["ciphertext"])

    assert _ctr_xcrypt(key, counter_block, plaintext) == ciphertext
    assert _ctr_xcrypt(key, counter_block, ciphertext) == plaintext


# ---------------------------------------------------------------------------
# V2 — random cross-checks against reference libraries
# ---------------------------------------------------------------------------


def test_v2_pkcs7_padding_matches_pycryptodome() -> None:
    for _ in range(1000):
        length = secrets.randbelow(1001)
        data = secrets.token_bytes(length)
        assert pkcs7_pad(data) == reference_pad(data, 16)


def test_v2_cbc_random_1000_against_pycryptodome() -> None:
    for _ in range(1000):
        key = secrets.token_bytes(16)
        iv = secrets.token_bytes(16)
        data = secrets.token_bytes(secrets.randbelow(1001))

        expected = ReferenceAES.new(key, ReferenceAES.MODE_CBC, iv).encrypt(
            reference_pad(data, 16)
        )
        assert cbc_encrypt(key, iv, data) == expected
        assert cbc_decrypt(key, iv, expected) == data


def test_v2_ctr_random_1000_against_cryptography() -> None:
    for _ in range(1000):
        key = secrets.token_bytes(16)
        nonce8 = secrets.token_bytes(8)
        data = secrets.token_bytes(secrets.randbelow(1001))

        expected = _reference_ctr(key, nonce8, data)
        assert ctr_crypt(key, nonce8, data) == expected
        assert ctr_crypt(key, nonce8, expected) == data


# ---------------------------------------------------------------------------
# V3 — round trips for arbitrary lengths
# ---------------------------------------------------------------------------


def test_v3_cbc_roundtrip_random_100() -> None:
    for _ in range(100):
        key = secrets.token_bytes(16)
        iv = secrets.token_bytes(16)
        data = secrets.token_bytes(secrets.randbelow(1001))
        assert cbc_decrypt(key, iv, cbc_encrypt(key, iv, data)) == data


def test_v3_ctr_roundtrip_random_100() -> None:
    for _ in range(100):
        key = secrets.token_bytes(16)
        nonce8 = secrets.token_bytes(8)
        data = secrets.token_bytes(secrets.randbelow(1001))
        assert ctr_crypt(key, nonce8, ctr_crypt(key, nonce8, data)) == data


# ---------------------------------------------------------------------------
# V4 — edge cases and invalid inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x00" * 15,
        b"\x00" * 17,
        b"\x00" * 16,
        b"\x00" * 15 + b"\x11",
        b"\x00" * 13 + b"\x03\x02\x03",
    ],
)
def test_v4_pkcs7_unpad_rejects_invalid_padding(data: bytes) -> None:
    with pytest.raises(ValueError):
        pkcs7_unpad(data)


def test_v4_pkcs7_unpad_rejects_invalid_padding_for_custom_block() -> None:
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x00" * 8, 8)
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x00" * 7 + b"\x09", 8)


@pytest.mark.parametrize("block", [0, -1, 256, 1000])
def test_v4_pkcs7_rejects_invalid_block_values(block: int) -> None:
    with pytest.raises(ValueError):
        pkcs7_pad(b"abc", block)
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x01" * 16, block)


@pytest.mark.parametrize("block", [1.5, "16", None, True, False])
def test_v4_pkcs7_rejects_non_integer_block_values(block) -> None:
    with pytest.raises(TypeError):
        pkcs7_pad(b"abc", block)
    with pytest.raises(TypeError):
        pkcs7_unpad(b"\x01" * 16, block)


@pytest.mark.parametrize(
    "call",
    [
        lambda: pkcs7_pad("abc"),
        lambda: pkcs7_unpad("abc"),
        lambda: cbc_encrypt("0" * 16, b"\x00" * 16, b"abc"),
        lambda: cbc_encrypt(b"\x00" * 16, "0" * 16, b"abc"),
        lambda: cbc_encrypt(b"\x00" * 16, b"\x00" * 16, "abc"),
        lambda: cbc_decrypt(b"\x00" * 16, b"\x00" * 16, "abc"),
        lambda: ctr_crypt("0" * 16, b"\x00" * 8, b"abc"),
        lambda: ctr_crypt(b"\x00" * 16, "0" * 8, b"abc"),
        lambda: ctr_crypt(b"\x00" * 16, b"\x00" * 8, "abc"),
        lambda: _cbc_raw_encrypt(b"\x00" * 16, b"\x00" * 16, "abc"),
        lambda: _cbc_raw_decrypt(b"\x00" * 16, b"\x00" * 16, "abc"),
        lambda: _ctr_xcrypt(b"\x00" * 16, b"\x00" * 16, "abc"),
    ],
)
def test_v4_non_bytes_like_raises_type_error(call) -> None:
    with pytest.raises(TypeError):
        call()


@pytest.mark.parametrize("length", [0, 1, 15, 17, 32])
def test_v4_cbc_rejects_wrong_key_or_iv_length(length: int) -> None:
    key = b"\x00" * 16
    iv = b"\x00" * 16
    with pytest.raises(ValueError):
        cbc_encrypt(b"\x00" * length, iv, b"abc")
    with pytest.raises(ValueError):
        cbc_encrypt(key, b"\x00" * length, b"abc")
    with pytest.raises(ValueError):
        cbc_decrypt(b"\x00" * length, iv, b"\x00" * 16)
    with pytest.raises(ValueError):
        cbc_decrypt(key, b"\x00" * length, b"\x00" * 16)


@pytest.mark.parametrize("length", [0, 1, 8, 15, 17, 32])
def test_v4_ctr_rejects_wrong_key_length(length: int) -> None:
    with pytest.raises(ValueError):
        ctr_crypt(b"\x00" * length, b"\x00" * 8, b"abc")


@pytest.mark.parametrize("length", [0, 1, 7, 9, 16, 32])
def test_v4_ctr_rejects_wrong_nonce_length(length: int) -> None:
    with pytest.raises(ValueError):
        ctr_crypt(b"\x00" * 16, b"\x00" * length, b"abc")


@pytest.mark.parametrize("length", [0, 1, 15, 17, 32])
def test_v4_cbc_decrypt_rejects_invalid_ciphertext_length(length: int) -> None:
    with pytest.raises(ValueError):
        cbc_decrypt(b"\x00" * 16, b"\x00" * 16, b"\x00" * length)


@pytest.mark.parametrize("length", [1, 15, 17, 31, 33])
def test_v4_cbc_raw_rejects_non_block_multiple(length: int) -> None:
    with pytest.raises(ValueError):
        _cbc_raw_encrypt(b"\x00" * 16, b"\x00" * 16, b"\x00" * length)
    with pytest.raises(ValueError):
        _cbc_raw_decrypt(b"\x00" * 16, b"\x00" * 16, b"\x00" * length)


@pytest.mark.parametrize("length", [1, 15, 16, 17, 31, 32, 33])
def test_v4_cbc_block_boundary_lengths(length: int) -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    data = bytes((index * 11 + 7) & 0xFF for index in range(length))

    ciphertext = cbc_encrypt(key, iv, data)

    assert len(ciphertext) == ((length // 16) + 1) * 16
    assert cbc_decrypt(key, iv, ciphertext) == data


@pytest.mark.parametrize("length", [1, 15, 16, 17, 31, 32, 33])
def test_v4_ctr_block_boundary_lengths(length: int) -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    nonce8 = bytes.fromhex("f0f1f2f3f4f5f6f7")
    data = bytes((index * 11 + 7) & 0xFF for index in range(length))

    ciphertext = ctr_crypt(key, nonce8, data)

    assert len(ciphertext) == length
    assert ctr_crypt(key, nonce8, ciphertext) == data


def test_v4_cbc_and_ctr_empty_inputs() -> None:
    key = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    nonce8 = secrets.token_bytes(8)

    assert cbc_encrypt(key, iv, b"") == encrypt_expected_for_empty(key, iv)
    assert cbc_decrypt(key, iv, cbc_encrypt(key, iv, b"")) == b""
    assert ctr_crypt(key, nonce8, b"") == b""
    assert _ctr_xcrypt(key, b"\x00" * 16, b"") == b""
    assert _cbc_raw_encrypt(key, iv, b"") == b""
    assert _cbc_raw_decrypt(key, iv, b"") == b""


def encrypt_expected_for_empty(key: bytes, iv: bytes) -> bytes:
    """CBC of the empty message is one block of PKCS#7 0x10 padding."""

    return _cbc_raw_encrypt(key, iv, b"\x10" * 16)


def test_v4_cbc_wrong_key_is_rejected_or_changes_the_plaintext() -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    wrong_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = b"wrong key must not silently succeed!!"
    ciphertext = cbc_encrypt(key, iv, plaintext)

    try:
        result = cbc_decrypt(wrong_key, iv, ciphertext)
    except ValueError:
        return
    assert result != plaintext


def test_v4_cbc_tampered_ciphertext_is_rejected_or_changes_the_plaintext() -> None:
    key = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    plaintext = b"tampering with one ciphertext byte must be visible"
    ciphertext = bytearray(cbc_encrypt(key, iv, plaintext))
    ciphertext[3] ^= 0x01

    try:
        result = cbc_decrypt(key, iv, bytes(ciphertext))
    except ValueError:
        return
    assert result != plaintext


def test_v4_ctr_accepts_bytearray_and_memoryview() -> None:
    key = bytearray.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    nonce = memoryview(bytes.fromhex("f0f1f2f3f4f5f6f7"))
    data = bytearray(bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"))

    expected = _reference_ctr(bytes(key), bytes(nonce), bytes(data))
    assert ctr_crypt(key, nonce, data) == expected
    assert cbc_encrypt(bytearray(key), memoryview(b"\x00" * 16), data).__class__ is bytes


def test_v4_ctr_internal_128_bit_counter_overflow() -> None:
    key = secrets.token_bytes(16)
    last_counter = b"\xff" * 16

    # Exactly one block fits at the last counter value.
    assert len(_ctr_xcrypt(key, last_counter, b"\x00" * 16)) == 16

    # A second block would need counter 2**128, which must be rejected.
    with pytest.raises(ValueError):
        _ctr_xcrypt(key, last_counter, b"\x00" * 17)


def test_v4_internal_helpers_validate_counter_length() -> None:
    for length in (0, 8, 15, 17, 32):
        with pytest.raises(ValueError):
            _ctr_xcrypt(b"\x00" * 16, b"\x00" * length, b"abc")
