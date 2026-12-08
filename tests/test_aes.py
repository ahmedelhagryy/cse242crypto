"""V1–V4 tests for AES-128 (C2).

V1: FIPS 197 Appendix B, Appendix C.1 and Appendix A.1, plus the Figure 7
    S-box (embedded here only, never in the library).
V2: 1000 random blocks cross-checked against pycryptodome in ECB mode.
V3: decrypt(encrypt(x)) == x for random keys and blocks.
V4: wrong lengths and wrong types.
"""

from __future__ import annotations

import secrets

import pytest
from Crypto.Cipher import AES as ReferenceAES

from cse242crypto.aes import (
    _INV_SBOX,
    _SBOX,
    decrypt_block,
    encrypt_block,
    expand_key,
)
from vectors import VECTORS, Vector

# FIPS 197 Figure 7.  This table lives in tests only; the library computes it.
FIPS_197_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _hex_vector(vector_id: str) -> dict[str, str]:
    payload = _vector(vector_id).payload
    return {
        "key": payload["key"],
        "plaintext": payload["plaintext"],
        "ciphertext": payload["ciphertext"],
    }


# ---------------------------------------------------------------------------
# V1 — S-box and key expansion
# ---------------------------------------------------------------------------


def test_v1_sbox_matches_fips_197_figure_7() -> None:
    assert list(_SBOX) == list(FIPS_197_SBOX)


def test_v1_sbox_sanity_anchors() -> None:
    for value, expected in _vector("V1-AES-SBOX").payload["values"].items():
        assert _SBOX[value] == expected, value


def test_v1_sbox_is_a_permutation() -> None:
    assert len(_SBOX) == 256
    assert len(set(_SBOX)) == 256
    assert sorted(_SBOX) == list(range(256))


def test_v1_inverse_sbox_is_the_computed_inverse() -> None:
    expected = [0] * 256
    for index, value in enumerate(FIPS_197_SBOX):
        expected[value] = index
    assert list(_INV_SBOX) == expected
    for value in range(256):
        assert _INV_SBOX[_SBOX[value]] == value


def test_v1_key_expansion_matches_fips_197_appendix_a1() -> None:
    payload = _vector("V1-AES-EXPAND-A1").payload
    key = bytes.fromhex(payload["key"])
    expected = [bytes.fromhex(value) for value in payload["round_keys"]]

    round_keys = expand_key(key)

    assert isinstance(round_keys, list)
    assert len(round_keys) == 11
    assert all(isinstance(round_key, bytes) for round_key in round_keys)
    assert all(len(round_key) == 16 for round_key in round_keys)
    assert [round_key.hex() for round_key in round_keys] == list(payload["round_keys"])
    assert round_keys[0] == key
    assert round_keys[-1].hex() == "d014f9a8c9ee2589e13f0cc8b6630ca6"
    assert round_keys == expected


# ---------------------------------------------------------------------------
# V1 — FIPS 197 cipher examples
# ---------------------------------------------------------------------------


def test_v1_appendix_b_encrypt_and_decrypt() -> None:
    values = _hex_vector("V1-AES-APP-B")
    key = bytes.fromhex(values["key"])
    plaintext = bytes.fromhex(values["plaintext"])
    ciphertext = bytes.fromhex(values["ciphertext"])

    assert encrypt_block(plaintext, key) == ciphertext
    assert decrypt_block(ciphertext, key) == plaintext


def test_v1_appendix_c1_encrypt_and_decrypt() -> None:
    values = _hex_vector("V1-AES-APP-C1")
    key = bytes.fromhex(values["key"])
    plaintext = bytes.fromhex(values["plaintext"])
    ciphertext = bytes.fromhex(values["ciphertext"])

    assert encrypt_block(plaintext, key) == ciphertext
    assert decrypt_block(ciphertext, key) == plaintext


# ---------------------------------------------------------------------------
# V2 — random cross-check against pycryptodome
# ---------------------------------------------------------------------------


def test_v2_1000_random_blocks_match_pycryptodome() -> None:
    for _ in range(1000):
        key = secrets.token_bytes(16)
        block = secrets.token_bytes(16)
        encryptor = ReferenceAES.new(key, ReferenceAES.MODE_ECB)
        decryptor = ReferenceAES.new(key, ReferenceAES.MODE_ECB)

        assert encrypt_block(block, key) == encryptor.encrypt(block)
        assert decrypt_block(block, key) == decryptor.decrypt(block)


# ---------------------------------------------------------------------------
# V3 — round trips
# ---------------------------------------------------------------------------


def test_v3_roundtrip_random_1000() -> None:
    for _ in range(1000):
        key = secrets.token_bytes(16)
        block = secrets.token_bytes(16)
        assert decrypt_block(encrypt_block(block, key), key) == block


def test_v3_encryption_is_deterministic_and_changes_the_block() -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    block = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    first = encrypt_block(block, key)
    second = encrypt_block(block, key)
    assert first == second
    assert first != block


# ---------------------------------------------------------------------------
# V4 — bytes-like inputs and invalid arguments
# ---------------------------------------------------------------------------


def test_v4_accepts_bytearray_and_memoryview() -> None:
    key = bytearray.fromhex("000102030405060708090a0b0c0d0e0f")
    block = memoryview(bytes.fromhex("00112233445566778899aabbccddeeff"))
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    assert encrypt_block(block, key) == expected
    assert decrypt_block(memoryview(expected), bytearray(key)) == bytes(block)


def test_v4_does_not_mutate_a_bytearray_input() -> None:
    key = bytearray(16)
    block = bytearray(range(16))
    key_copy = bytes(key)
    block_copy = bytes(block)

    encrypt_block(block, key)

    assert bytes(key) == key_copy
    assert bytes(block) == block_copy


@pytest.mark.parametrize("length", [0, 1, 15, 17, 32])
def test_v4_encrypt_rejects_wrong_block_length(length: int) -> None:
    with pytest.raises(ValueError):
        encrypt_block(b"\x00" * length, b"\x00" * 16)


@pytest.mark.parametrize("length", [0, 1, 15, 17, 32])
def test_v4_encrypt_rejects_wrong_key_length(length: int) -> None:
    with pytest.raises(ValueError):
        encrypt_block(b"\x00" * 16, b"\x00" * length)


@pytest.mark.parametrize("length", [0, 1, 15, 17, 32])
def test_v4_decrypt_rejects_wrong_block_length(length: int) -> None:
    with pytest.raises(ValueError):
        decrypt_block(b"\x00" * length, b"\x00" * 16)


@pytest.mark.parametrize("length", [0, 1, 15, 17, 32])
def test_v4_expand_key_rejects_wrong_length(length: int) -> None:
    with pytest.raises(ValueError):
        expand_key(b"\x00" * length)


@pytest.mark.parametrize(
    "call",
    [
        lambda: encrypt_block("0" * 16, b"\x00" * 16),
        lambda: encrypt_block(b"\x00" * 16, "0" * 16),
        lambda: encrypt_block(16, b"\x00" * 16),
        lambda: encrypt_block(b"\x00" * 16, 16),
        lambda: decrypt_block(None, b"\x00" * 16),
        lambda: decrypt_block(b"\x00" * 16, [0] * 16),
        lambda: expand_key(16),
        lambda: expand_key(None),
    ],
)
def test_v4_non_bytes_like_raises_type_error(call) -> None:
    with pytest.raises(TypeError):
        call()


def test_v4_expand_key_does_not_mutate_input() -> None:
    key = bytearray.fromhex("000102030405060708090a0b0c0d0e0f")
    copy = bytes(key)
    expand_key(key)
    assert bytes(key) == copy
