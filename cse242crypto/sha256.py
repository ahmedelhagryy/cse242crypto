"""SHA-256 (FIPS 180-4).

The implementation follows FIPS 180-4 Sections 4.1.2, 4.2.2, 5.1.1, 5.3.3
and 6.2:

* messages are processed in 512-bit (64-byte) blocks;
* the final block contains ``0x80``, zero padding and the 64-bit big-endian
  message bit length;
* the compression function runs 64 rounds over eight 32-bit words.

The round constants ``K`` and the initial hash value ``H(0)`` are the constants
published in FIPS 180-4 Sections 4.2.2 and 5.3.3.  They are standard
constants, not answers to test cases.

Only integer arithmetic and the standard library are used: there is no
``hashlib``, ``pow``, ``math`` or reference crypto library in this module.
"""

from __future__ import annotations

_MASK32 = 0xFFFFFFFF
_BLOCK_BYTES = 64
_DIGEST_BYTES = 32
_LENGTH_BYTES = 8

# FIPS 180-4 Section 4.2.2: the first 32 bits of the fractional parts of the
# cube roots of the first 64 prime numbers.
_K: tuple[int, ...] = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

# FIPS 180-4 Section 5.3.3: the initial hash value H(0).
_H0: tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)


def _as_bytes_like(value: object, name: str) -> bytes:
    """Convert a bytes-like object to ``bytes``, or raise ``TypeError``."""

    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes, bytearray or memoryview")


def _rotr(value: int, shift: int) -> int:
    """Rotate a 32-bit word right by *shift* bits (FIPS 180-4 Section 3.2)."""

    return ((value >> shift) | (value << (32 - shift))) & _MASK32


def _compress(state: list[int], block: bytes) -> None:
    """Apply one SHA-256 compression function to *state*.

    FIPS 180-4 Section 6.2.2, steps 1-3: build the 64-word message schedule
    ``W`` and run the 64 rounds.  ``state`` is updated in place.
    """

    words = [0] * 64
    for index in range(16):
        offset = index * 4
        words[index] = int.from_bytes(block[offset : offset + 4], "big")

    for index in range(16, 64):
        previous_15 = words[index - 15]
        previous_2 = words[index - 2]
        sigma0 = (
            _rotr(previous_15, 7)
            ^ _rotr(previous_15, 18)
            ^ (previous_15 >> 3)
        )
        sigma1 = (
            _rotr(previous_2, 17)
            ^ _rotr(previous_2, 19)
            ^ (previous_2 >> 10)
        )
        words[index] = (
            words[index - 16] + sigma0 + words[index - 7] + sigma1
        ) & _MASK32

    a, b, c, d, e, f, g, h = state

    for index in range(64):
        big_sigma1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        choose = (e & f) ^ ((~e) & g)
        temp1 = (h + big_sigma1 + choose + _K[index] + words[index]) & _MASK32
        big_sigma0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (big_sigma0 + majority) & _MASK32

        h = g
        g = f
        f = e
        e = (d + temp1) & _MASK32
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & _MASK32

    state[0] = (state[0] + a) & _MASK32
    state[1] = (state[1] + b) & _MASK32
    state[2] = (state[2] + c) & _MASK32
    state[3] = (state[3] + d) & _MASK32
    state[4] = (state[4] + e) & _MASK32
    state[5] = (state[5] + f) & _MASK32
    state[6] = (state[6] + g) & _MASK32
    state[7] = (state[7] + h) & _MASK32


class SHA256:
    """Incremental SHA-256 hasher.

    ``update`` may be called any number of times.  ``digest`` returns the
    32-byte digest and does not consume or mutate the hasher's state, so it is
    safe to call repeatedly and to keep updating afterwards.
    """

    def __init__(self) -> None:
        self._state: list[int] = list(_H0)
        self._buffer = bytearray()
        self._length = 0

    def update(self, data: bytes) -> None:
        """Append *data* to the message.

        FIPS 180-4 Section 5.1.1: the message is consumed in 64-byte blocks as
        soon as a full block is available.
        """

        payload = _as_bytes_like(data, "data")
        self._length += len(payload)
        self._buffer.extend(payload)

        while len(self._buffer) >= _BLOCK_BYTES:
            _compress(self._state, bytes(self._buffer[:_BLOCK_BYTES]))
            del self._buffer[:_BLOCK_BYTES]

    def digest(self) -> bytes:
        """Return the 32-byte SHA-256 digest.

        FIPS 180-4 Section 5.1.1: append ``0x80``, zero bits and the 64-bit
        big-endian message bit length so that the padded message is a multiple
        of 512 bits.  A copy of the state is used so the hasher remains usable.
        """

        state = list(self._state)
        buffer = bytes(self._buffer)

        # The length field is the message length in bits modulo 2**64, as
        # specified by the 64-bit field in FIPS 180-4 Section 5.1.1.
        bit_length = (self._length * 8) & 0xFFFFFFFFFFFFFFFF
        zero_bytes = (56 - (len(buffer) + 1) % _BLOCK_BYTES) % _BLOCK_BYTES
        tail = (
            buffer
            + b"\x80"
            + b"\x00" * zero_bytes
            + bit_length.to_bytes(_LENGTH_BYTES, "big")
        )

        for offset in range(0, len(tail), _BLOCK_BYTES):
            _compress(state, tail[offset : offset + _BLOCK_BYTES])

        return b"".join(word.to_bytes(4, "big") for word in state)


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of *data*."""

    hasher = SHA256()
    hasher.update(data)
    return hasher.digest()
