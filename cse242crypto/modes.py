"""PKCS#7 padding, CBC and CTR modes of operation.

References:

- NIST SP 800-38A, Section 6.2 (CBC) and Section 6.5 (CTR).
- RFC 5652, Section 6.3 (PKCS#7 padding construction).

The public functions accept ``bytes``, ``bytearray`` and ``memoryview`` and
always return ``bytes``.  Two internal helpers are provided for the official
no-padding SP 800-38A vectors and for exercising the full-width CTR counter:

- ``_cbc_raw_encrypt`` / ``_cbc_raw_decrypt``: CBC without padding.
- ``_ctr_xcrypt``: CTR with a full 16-byte initial counter block.

The public ``ctr_crypt`` API uses an 8-byte nonce followed by a 64-bit
big-endian counter starting at 0, as required by the project API.  The
SP 800-38A CTR example uses a full 16-byte counter block, which only the
internal helper can express.
"""

from __future__ import annotations

from .aes import decrypt_block, encrypt_block

_BLOCK_SIZE = 16
_MAX_BLOCK_SIZE = 255
_COUNTER_MODULUS_64 = 1 << 64


def _as_bytes_like(value: object, name: str) -> bytes:
    """Convert a bytes-like object to ``bytes``, or raise ``TypeError``."""

    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes, bytearray or memoryview")


def _require_length(value: object, name: str, length: int) -> bytes:
    """Validate a bytes-like value with an exact length."""

    data = _as_bytes_like(value, name)
    if len(data) != length:
        raise ValueError(f"{name} must be exactly {length} bytes")
    return data


def _require_key(key: object) -> bytes:
    return _require_length(key, "key", _BLOCK_SIZE)


def _require_iv(iv: object) -> bytes:
    return _require_length(iv, "iv", _BLOCK_SIZE)


def _require_counter_block(counter_block: object) -> bytes:
    return _require_length(counter_block, "counter block", _BLOCK_SIZE)


def _require_block_size(block: object) -> int:
    """Validate a PKCS#7 block size.

    RFC 5652 Section 6.3 uses a padding byte, so the block size must fit in
    one byte: ``1 <= block <= 255``.  ``bool`` is rejected explicitly.
    """

    if isinstance(block, bool) or not isinstance(block, int):
        raise TypeError("block must be an int")
    if not 1 <= block <= _MAX_BLOCK_SIZE:
        raise ValueError(f"block must be in [1, {_MAX_BLOCK_SIZE}]")
    return block


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR two byte strings, stopping at the shorter one."""

    return bytes(a ^ b for a, b in zip(left, right))


def pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    """Append PKCS#7 padding to *data*.

    RFC 5652 Section 6.3: if ``n`` bytes are missing to reach a multiple of
    *block*, append ``n`` copies of the byte ``n``.  A full block is always
    appended when the input is already a multiple of *block*, including for an
    empty input.
    """

    payload = _as_bytes_like(data, "data")
    block_size = _require_block_size(block)

    padding_length = block_size - (len(payload) % block_size)
    return payload + bytes([padding_length]) * padding_length


def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    """Remove and validate PKCS#7 padding.

    The input must be non-empty and a multiple of *block*.  The last byte must
    be in ``1..block``, and every one of the last ``padding_length`` bytes must
    equal that value; otherwise ``ValueError`` is raised.  This deliberately
    rejects the malformed cases listed in the project's V4 tests.
    """

    payload = _as_bytes_like(data, "data")
    block_size = _require_block_size(block)

    if len(payload) == 0 or len(payload) % block_size != 0:
        raise ValueError("padded data must be a non-empty multiple of the block size")

    padding_length = payload[-1]
    if not 1 <= padding_length <= block_size:
        raise ValueError("invalid padding length")
    if payload[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("invalid padding bytes")

    return payload[:-padding_length]


def _cbc_raw_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """CBC encryption without padding (SP 800-38A, Section 6.2).

    ``C_0 = IV`` and ``C_i = E(P_i xor C_{i-1})``.  The input length must be a
    multiple of 16 bytes; an empty input returns ``b""``.
    """

    key_bytes = _require_key(key)
    iv_bytes = _require_iv(iv)
    payload = _as_bytes_like(plaintext, "plaintext")

    if len(payload) % _BLOCK_SIZE != 0:
        raise ValueError("plaintext length must be a multiple of 16 bytes")

    previous = iv_bytes
    output = bytearray()
    for offset in range(0, len(payload), _BLOCK_SIZE):
        block = _xor_bytes(payload[offset : offset + _BLOCK_SIZE], previous)
        previous = encrypt_block(block, key_bytes)
        output.extend(previous)
    return bytes(output)


def _cbc_raw_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """CBC decryption without padding (SP 800-38A, Section 6.2).

    ``P_i = D(C_i) xor C_{i-1}`` with ``C_0 = IV``.  The input length must be a
    multiple of 16 bytes; an empty input returns ``b""``.
    """

    key_bytes = _require_key(key)
    iv_bytes = _require_iv(iv)
    payload = _as_bytes_like(ciphertext, "ciphertext")

    if len(payload) % _BLOCK_SIZE != 0:
        raise ValueError("ciphertext length must be a multiple of 16 bytes")

    previous = iv_bytes
    output = bytearray()
    for offset in range(0, len(payload), _BLOCK_SIZE):
        cipher_block = payload[offset : offset + _BLOCK_SIZE]
        decrypted = decrypt_block(cipher_block, key_bytes)
        output.extend(_xor_bytes(decrypted, previous))
        previous = cipher_block
    return bytes(output)


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt with AES-CBC and PKCS#7 padding.

    Padding is always applied, even when the plaintext is already a multiple of
    16 bytes, so the ciphertext is always at least one block and decryption can
    unambiguously recover the original length.
    """

    key_bytes = _require_key(key)
    iv_bytes = _require_iv(iv)
    payload = _as_bytes_like(plaintext, "plaintext")

    padded = pkcs7_pad(payload, _BLOCK_SIZE)
    return _cbc_raw_encrypt(key_bytes, iv_bytes, padded)


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC and remove/validate PKCS#7 padding.

    The ciphertext must be non-empty and a multiple of 16 bytes.  Invalid
    padding raises ``ValueError``; there is no oracle-resistant error handling
    here, which is documented as a limitation of the course-level CBC API.
    """

    key_bytes = _require_key(key)
    iv_bytes = _require_iv(iv)
    payload = _as_bytes_like(ciphertext, "ciphertext")

    if len(payload) == 0 or len(payload) % _BLOCK_SIZE != 0:
        raise ValueError("ciphertext must be a non-empty multiple of 16 bytes")

    padded_plaintext = _cbc_raw_decrypt(key_bytes, iv_bytes, payload)
    return pkcs7_unpad(padded_plaintext, _BLOCK_SIZE)


def _ctr_xcrypt(key: bytes, counter_block16: bytes, data: bytes) -> bytes:
    """CTR encryption/decryption with a full 16-byte counter block.

    SP 800-38A Section 6.5: ``O_i = E(CB_i)`` and ``C_i = P_i xor O_i``.  The
    counter block is incremented as a full 128-bit big-endian integer, which is
    what the SP 800-38A F.5 vector requires.  The last partial block is XORed
    with the corresponding prefix of the keystream.
    """

    key_bytes = _require_key(key)
    counter_block = _require_counter_block(counter_block16)
    payload = _as_bytes_like(data, "data")

    counter_value = int.from_bytes(counter_block, "big")
    output = bytearray()
    for offset in range(0, len(payload), _BLOCK_SIZE):
        if counter_value >= 1 << 128:
            raise ValueError("CTR counter overflow beyond 128 bits")
        keystream = encrypt_block(counter_value.to_bytes(16, "big"), key_bytes)
        chunk = payload[offset : offset + _BLOCK_SIZE]
        output.extend(a ^ b for a, b in zip(chunk, keystream))
        counter_value += 1
    return bytes(output)


def ctr_crypt(key: bytes, nonce8: bytes, data: bytes) -> bytes:
    """CTR encryption/decryption using an 8-byte nonce.

    The initial counter block is ``nonce8 || 0`` as a 64-bit big-endian
    counter, and it increments once per keystream block.  Encryption and
    decryption are the same operation.  Empty data returns ``b""``.

    A counter overflow beyond 64 bits is rejected with ``ValueError``.  This
    guard is defensive: it would require more than ``2**64`` blocks, which no
    realistic in-memory input can reach.
    """

    key_bytes = _require_key(key)
    nonce = _require_length(nonce8, "nonce", 8)
    payload = _as_bytes_like(data, "data")

    block_count = (len(payload) + _BLOCK_SIZE - 1) // _BLOCK_SIZE
    if block_count > _COUNTER_MODULUS_64:
        raise ValueError("CTR counter overflow beyond 64 bits")

    counter_block = nonce + b"\x00" * 8
    return _ctr_xcrypt(key_bytes, counter_block, payload)
