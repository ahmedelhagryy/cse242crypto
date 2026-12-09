"""V1–V4 tests for RSA (C5, RFC 8017).

V1: the textbook example (p=61, q=53, e=17, d=2753), the DigestInfo DER
    prefix, the EMSA-PKCS1-v1_5 EM layout, and a check that decryption and
    signing actually use the CRT parameters.
V2: 1000 random messages cross-checked against pycryptodome's PKCS#1 v1.5
    signature, in both directions; one 2048-bit key is marked slow.
V3: raw encrypt/decrypt round trips and sign/verify round trips for message
    lengths 0..1000.
V4: tampered signatures, wrong message/key, malformed lengths, s >= n, a
    leading-zero signature, non-canonical EM encodings, the 496/488-bit
    modulus boundary, key-generation limits and corrupted keys.

Tests may use ``pow``, ``math``, ``hashlib`` and reference libraries; the
library itself may not.
"""

from __future__ import annotations

import hashlib
import math
import secrets

import pytest
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Util.number import isPrime

import cse242crypto.rsa as rsa
from cse242crypto.numtheory import egcd, gen_prime, modinv
from cse242crypto.rsa import (
    MAX_KEYGEN_ATTEMPTS,
    PrivateKey,
    PublicKey,
    decrypt,
    encrypt,
    generate_keypair,
    sign,
    sign_digest,
    verify,
    verify_digest,
)
from vectors import VECTORS, Vector


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _pattern(length: int) -> bytes:
    return bytes((index * 37 + 11) & 0xFF for index in range(length))


def _lcm(a: int, b: int) -> int:
    return a // math.gcd(a, b) * b


def _key_bytes(modulus: int) -> int:
    return (modulus.bit_length() + 7) // 8


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def _der_oid(arcs: tuple[int, ...]) -> bytes:
    body = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append((arc & 0x7F) | 0x80)
            arc >>= 7
        body.extend(reversed(chunk))
    return _der_tlv(0x06, bytes(body))


def _digest_info_prefix(digest_length: int = 32) -> bytes:
    """Rebuild the SHA-256 DigestInfo DER prefix from its pieces."""

    oid = _der_oid((2, 16, 840, 1, 101, 3, 4, 2, 1))
    algorithm = _der_tlv(0x30, oid + b"\x05\x00")  # NULL parameters
    octet_string = _der_tlv(0x04, b"\x00" * digest_length)
    full = _der_tlv(0x30, algorithm + octet_string)
    return full[:-digest_length]


def _emsa_encode(
    digest: bytes, k: int, prefix: bytes | None = None
) -> bytes:
    prefix = _digest_info_prefix() if prefix is None else prefix
    t = prefix + digest
    if k < len(t) + 11:
        raise ValueError("modulus too small for this test helper")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def _recover_em(signature: bytes, public: PublicKey) -> bytes:
    n, e = public
    return pow(int.from_bytes(signature, "big"), e, n).to_bytes(
        _key_bytes(n), "big"
    )


def _sign_em(em: bytes, private: PrivateKey) -> bytes:
    assert int.from_bytes(em, "big") < private.n
    return pow(int.from_bytes(em, "big"), private.d, private.n).to_bytes(
        _key_bytes(private.n), "big"
    )


def _manual_keypair(bits: int, e: int = 65537) -> tuple[PublicKey, PrivateKey]:
    """Build a key for a small boundary size that keygen deliberately rejects."""

    p_bits = bits // 2
    q_bits = bits - p_bits
    while True:
        p = gen_prime(p_bits)
        q = gen_prime(q_bits)
        if p == q:
            continue
        if (p * q).bit_length() != bits:
            continue
        if egcd(e, p - 1)[0] != 1 or egcd(e, q - 1)[0] != 1:
            continue
        n = p * q
        d = modinv(e, _lcm(p - 1, q - 1))
        return (
            PublicKey(n, e),
            PrivateKey(
                n, d, p, q, d % (p - 1), d % (q - 1), modinv(q, p)
            ),
        )


def _textbook_private() -> PrivateKey:
    payload = _vector("V1-RSA-TEXTBOOK-61-53-17").payload
    return PrivateKey(
        payload["n"],
        payload["d"],
        payload["p"],
        payload["q"],
        payload["dp"],
        payload["dq"],
        payload["qinv"],
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def rsa_key() -> tuple[PublicKey, PrivateKey]:
    return generate_keypair(bits=512)


@pytest.fixture(scope="session")
def other_key() -> tuple[PublicKey, PrivateKey]:
    return generate_keypair(bits=512)


@pytest.fixture(scope="session")
def reference_key(rsa_key: tuple[PublicKey, PrivateKey]) -> RSA.RsaKey:
    public, private = rsa_key
    return RSA.construct(
        (private.n, public.e, private.d, private.p, private.q)
    )


# ---------------------------------------------------------------------------
# V1 — fixed vectors and structure
# ---------------------------------------------------------------------------


def test_v1_textbook_known_ciphertext() -> None:
    payload = _vector("V1-RSA-TEXTBOOK-61-53-17").payload
    public = PublicKey(payload["n"], payload["e"])

    assert encrypt(payload["m"], public) == payload["c"]


def test_v1_textbook_all_3233_messages() -> None:
    payload = _vector("V1-RSA-TEXTBOOK-61-53-17").payload
    n, e, d = payload["n"], payload["e"], payload["d"]
    p, q = payload["p"], payload["q"]
    public = PublicKey(n, e)
    private = _textbook_private()

    lambda_d = payload["lambda_d"]
    lambda_private = PrivateKey(
        n,
        lambda_d,
        p,
        q,
        lambda_d % (p - 1),
        lambda_d % (q - 1),
        payload["qinv"],
    )

    for message in range(n):
        ciphertext = encrypt(message, public)
        assert ciphertext == pow(message, e, n)
        assert decrypt(ciphertext, private) == message
        assert decrypt(ciphertext, lambda_private) == message
        assert decrypt(ciphertext, private) == pow(ciphertext, d, n)


def test_v1_digestinfo_prefix_rebuilt_from_der(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    payload = _vector("V1-RSA-DIGESTINFO-SHA256").payload
    prefix = _digest_info_prefix()
    digest = hashlib.sha256(b"DigestInfo from DER pieces").digest()

    assert prefix.hex() == payload["prefix"]
    assert len(prefix) == 19
    assert len(prefix) + payload["digest_len"] == payload["t_len"] == 51
    assert payload["t_len"] + 11 == payload["min_k"] == 62

    public, private = rsa_key
    em = _recover_em(sign_digest(digest, private), public)
    assert em[-(len(prefix) + len(digest)) :] == prefix + digest


def test_v1_emsa_pkcs1_v15_layout(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    digest = hashlib.sha256(b"EMSA-PKCS1-v1_5 layout").digest()
    k = _key_bytes(public.n)

    signature = sign_digest(digest, private)
    assert len(signature) == k

    em = _recover_em(signature, public)
    assert em == _emsa_encode(digest, k)
    assert em[:2] == b"\x00\x01"
    assert em[2 : 2 + (k - 54)] == b"\xff" * (k - 54)
    assert em[k - 52] == 0x00
    assert em[k - 51 :] == _digest_info_prefix() + digest


def test_v1_sign_and_decrypt_use_crt(
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    calls: list[tuple[int, int, int]] = []
    real_modexp = rsa.modexp

    def spy(base: int, exp: int, mod: int) -> int:
        calls.append((base, exp, mod))
        return real_modexp(base, exp, mod)

    monkeypatch.setattr(rsa, "modexp", spy)

    calls.clear()
    sign(b"CRT path", private)
    assert any(exp == private.dp and mod == private.p for _, exp, mod in calls)
    assert any(exp == private.dq and mod == private.q for _, exp, mod in calls)
    assert all(exp != private.d for _, exp, _ in calls)

    ciphertext = encrypt(123456789, public)
    calls.clear()
    assert decrypt(ciphertext, private) == 123456789
    assert any(exp == private.dp and mod == private.p for _, exp, mod in calls)
    assert any(exp == private.dq and mod == private.q for _, exp, mod in calls)
    assert all(exp != private.d for _, exp, _ in calls)


def test_v1_namedtuple_and_plain_tuple_access() -> None:
    private = _textbook_private()
    public = PublicKey(private.n, 17)
    n, e = public
    n2, d, p, q, dp, dq, qinv = private

    assert (n, e) == (3233, 17)
    assert (n2, d, p, q, dp, dq, qinv) == tuple(private)
    assert isinstance(public, tuple) and isinstance(private, tuple)
    assert encrypt(65, (private.n, 17)) == 2790
    assert decrypt(2790, tuple(private)) == 65


# ---------------------------------------------------------------------------
# V2 — cross-checks against pycryptodome
# ---------------------------------------------------------------------------


def test_v2_reference_key_matches_crt_parameters(
    rsa_key: tuple[PublicKey, PrivateKey],
    reference_key: RSA.RsaKey,
) -> None:
    public, private = rsa_key

    assert reference_key.n == private.n == public.n
    assert reference_key.e == public.e
    assert reference_key.d == private.d
    assert reference_key.p == private.p
    assert reference_key.q == private.q
    assert reference_key.dp == private.dp
    assert reference_key.dq == private.dq
    assert reference_key.invq == private.qinv
    # pycryptodome's ``u``/``invp`` is p**-1 mod q, the opposite orientation
    # from PKCS#1 qInv.
    assert reference_key.u == modinv(private.p, private.q)


def test_v2_1000_random_messages_match_reference(
    rsa_key: tuple[PublicKey, PrivateKey],
    reference_key: RSA.RsaKey,
) -> None:
    public, private = rsa_key
    signer = pkcs1_15.new(reference_key)
    verifier = pkcs1_15.new(reference_key.publickey())

    for _ in range(1000):
        message = secrets.token_bytes(secrets.randbelow(1001))
        ours = sign(message, private)
        reference = signer.sign(SHA256.new(message))

        assert ours == reference
        assert verifier.verify(SHA256.new(message), ours) is None
        assert verify(message, reference, public) is True


def test_v2_generated_512_bit_key_parameters(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key

    assert isinstance(public, PublicKey)
    assert isinstance(private, PrivateKey)
    assert public.n.bit_length() == 512
    assert private.n == public.n
    assert private.p.bit_length() == 256
    assert private.q.bit_length() == 256
    assert private.p != private.q
    assert isPrime(private.p)
    assert isPrime(private.q)

    lam = _lcm(private.p - 1, private.q - 1)
    assert 0 < private.d < lam
    assert (public.e * private.d) % lam == 1
    assert private.dp == private.d % (private.p - 1)
    assert private.dq == private.d % (private.q - 1)
    assert (private.qinv * private.q) % private.p == 1


@pytest.mark.slow
def test_v2_2048_bit_key_matches_reference() -> None:
    public, private = generate_keypair(bits=2048)

    assert public.n.bit_length() == 2048
    assert private.p.bit_length() == 1024
    assert private.q.bit_length() == 1024

    reference = RSA.construct(
        (private.n, public.e, private.d, private.p, private.q)
    )
    assert reference.dp == private.dp
    assert reference.dq == private.dq
    assert reference.invq == private.qinv

    signer = pkcs1_15.new(reference)
    for length in (0, 1, 15, 16, 17, 255, 256, 1000):
        message = _pattern(length)
        ours = sign(message, private)
        assert ours == signer.sign(SHA256.new(message))
        assert verify(message, ours, public) is True


# ---------------------------------------------------------------------------
# V3 — round trips
# ---------------------------------------------------------------------------


def test_v3_raw_encrypt_decrypt_roundtrip(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    values = [0, 1, 2, public.n - 2, public.n - 1]
    values.extend(secrets.randbelow(public.n) for _ in range(1000))

    for message in values:
        ciphertext = encrypt(message, public)
        assert ciphertext == pow(message, public.e, public.n)
        assert decrypt(ciphertext, private) == message


def test_v3_sign_verify_roundtrip_lengths_0_to_1000(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    k = _key_bytes(public.n)

    for length in range(1001):
        message = _pattern(length)
        signature = sign(message, private)
        assert len(signature) == k
        assert verify(message, signature, public) is True


def test_v3_sign_digest_matches_sign(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key

    for message in (b"", b"a", b"x" * 55, b"x" * 56, b"x" * 64, b"x" * 1000):
        digest = hashlib.sha256(message).digest()
        from_digest = sign_digest(digest, private)

        assert from_digest == sign(message, private)
        assert verify_digest(digest, from_digest, public) is True
        assert verify(message, from_digest, public) is True


# ---------------------------------------------------------------------------
# V4 — edge cases, boundaries and key validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("position", [0, 1, 31, -2, -1])
def test_v4_tampered_signature_rejected(
    rsa_key: tuple[PublicKey, PrivateKey], position: int
) -> None:
    public, private = rsa_key
    signature = bytearray(sign(b"tampered signature", private))
    signature[position] ^= 0x01

    assert verify(b"tampered signature", bytes(signature), public) is False


def test_v4_wrong_message_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    signature = sign(b"message one", private)

    assert verify(b"message two", signature, public) is False


def test_v4_wrong_key_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
    other_key: tuple[PublicKey, PrivateKey],
) -> None:
    _, private = rsa_key
    other_public, _ = other_key
    signature = sign(b"wrong key", private)

    assert verify(b"wrong key", signature, other_public) is False


@pytest.mark.parametrize("length", [0, 1, 61, 63, 65, 128])
def test_v4_wrong_signature_length_rejected(
    rsa_key: tuple[PublicKey, PrivateKey], length: int
) -> None:
    public, _ = rsa_key

    assert verify(b"length", b"\x00" * length, public) is False


def test_v4_signature_not_less_than_n_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, _ = rsa_key
    k = _key_bytes(public.n)

    assert verify(b"range", public.n.to_bytes(k, "big"), public) is False
    assert verify(b"range", b"\xff" * k, public) is False


def test_v4_all_zero_signature_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, _ = rsa_key

    assert verify(b"zero", b"\x00" * _key_bytes(public.n), public) is False


def test_v4_verify_uses_secrets_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    """The final EM comparison must go through secrets.compare_digest."""

    public, private = rsa_key
    real = secrets.compare_digest
    calls: list[tuple[bytes, bytes]] = []

    def spy(left: bytes, right: bytes) -> bool:
        calls.append((bytes(left), bytes(right)))
        return real(left, right)

    monkeypatch.setattr("secrets.compare_digest", spy)

    signature = sign(b"constant-time compare", private)
    assert verify(b"constant-time compare", signature, public) is True
    assert len(calls) == 1
    assert calls[0][0] == calls[0][1]

    # A forged but well-formed signature still reaches the same comparison.
    forged = bytes([signature[0] ^ 0x01]) + signature[1:]
    assert verify(b"constant-time compare", forged, public) is False
    assert len(calls) == 2
    assert calls[1][0] != calls[1][1]


def test_v4_verify_checks_signature_before_hashing(
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    """Public signature checks must run before the message is hashed.

    The 4 KiB message is deliberately small: this test asserts the hash call
    count, not elapsed time.  Hashes are the expensive part (~10.9 s for the
    motivating 4 MB case), so a malformed signature must not trigger one.
    """

    public, _ = rsa_key
    k = _key_bytes(public.n)
    calls: list[int] = []
    real_sha256 = rsa.sha256

    def spy(data: bytes) -> bytes:
        calls.append(len(data))
        return real_sha256(data)

    monkeypatch.setattr(rsa, "sha256", spy)

    message = b"x" * 4096
    assert verify(message, b"\x00" * (k - 1), public) is False  # wrong length
    assert calls == []

    assert verify(message, b"\xff" * k, public) is False  # s >= n
    assert calls == []

    # Control: a well-formed but bogus signature does reach the hash, which
    # proves the spy is active and the two early exits above are real.
    assert verify(message, b"\x00" * k, public) is False
    assert calls == [len(message)]


def test_v4_verify_rejects_small_modulus_before_hashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A key too small for a SHA-256 DigestInfo must fail before hashing."""

    public = PublicKey(3233, 17)  # k = 2 bytes, far below the 62-byte minimum
    calls: list[int] = []
    real_sha256 = rsa.sha256

    def spy(data: bytes) -> bytes:
        calls.append(len(data))
        return real_sha256(data)

    monkeypatch.setattr(rsa, "sha256", spy)

    assert _key_bytes(public.n) == 2
    assert verify(b"small modulus", b"\x00\x01", public) is False
    assert calls == []


def test_v4_leading_zero_signature_kept_and_verified(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    k = _key_bytes(public.n)

    for counter in range(5000):
        message = counter.to_bytes(2, "big")
        signature = sign(message, private)
        if signature[0] == 0x00:
            break
    else:
        pytest.fail("no signature with a leading zero byte was found")

    assert len(signature) == k
    assert verify(message, signature, public) is True


def test_v4_noncanonical_em_with_extra_zero_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    k = _key_bytes(public.n)
    digest = hashlib.sha256(b"non-canonical EM").digest()
    t = _digest_info_prefix() + digest

    em = b"\x00\x01" + b"\xff" * (k - len(t) - 4) + b"\x00\x00" + t
    assert len(em) == k
    signature = _sign_em(em, private)

    assert verify_digest(digest, signature, public) is False


def test_v4_wrong_digestinfo_byte_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    k = _key_bytes(public.n)
    digest = hashlib.sha256(b"wrong DigestInfo").digest()

    prefix = bytearray(_digest_info_prefix())
    prefix[14] ^= 0x01  # last OID byte: SHA-256 -> a different OID
    em = _emsa_encode(digest, k, prefix=bytes(prefix))
    signature = _sign_em(em, private)

    assert verify_digest(digest, signature, public) is False


def test_v4_raw_out_of_range_values_rejected(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key

    for value in (-1, public.n, public.n + 1):
        with pytest.raises(ValueError):
            encrypt(value, public)
        with pytest.raises(ValueError):
            decrypt(value, private)


@pytest.mark.parametrize(
    "bits", [-1, 0, 2, 256, 511, 512.0, "512", None, True]
)
def test_v4_keygen_rejects_bad_bits(bits: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        generate_keypair(bits=bits)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "e", [0, 1, 2, 4, -3, 65537.0, "65537", None, True]
)
def test_v4_keygen_rejects_bad_e(e: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        generate_keypair(bits=512, e=e)  # type: ignore[arg-type]


def test_v4_keygen_rejects_e_at_or_above_bound() -> None:
    with pytest.raises(ValueError):
        generate_keypair(bits=512, e=(1 << 511) + 1)


def test_v4_keygen_supports_odd_bit_length() -> None:
    public, private = generate_keypair(bits=513)

    assert public.n.bit_length() == 513
    assert private.p.bit_length() == 256
    assert private.q.bit_length() == 257


def test_v4_generated_keys_have_distinct_primes() -> None:
    """Sanity check on real keygen output, not the mutation-5 guard.

    Two independently drawn 256-bit primes are essentially never equal, so
    this assertion is expected to pass on every run; it is a cheap property
    check, not a test that can reliably catch a removed ``p == q`` rejection.
    The guard for that mutation is the repeated-value test below, which
    injects a constant from gen_prime.
    """

    for _ in range(5):
        _, private = generate_keypair(bits=512)
        assert private.p != private.q


def test_v4_keygen_stops_after_100_failed_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutation-5 guard: repeated gen_prime values exhaust the retry budget.

    The fake always returns the same prime, so ``p == q`` rejects every
    attempt and keygen must stop after exactly MAX_KEYGEN_ATTEMPTS pairs
    instead of looping forever.  This is the test that catches removal of the
    ``p == q`` check; the property test above almost never can.
    """

    fixed = gen_prime(256)
    while egcd(65537, fixed - 1)[0] != 1:
        fixed = gen_prime(256)
    calls: list[int] = []

    def fake_gen_prime(bits: int) -> int:
        calls.append(bits)
        return fixed

    monkeypatch.setattr(rsa, "gen_prime", fake_gen_prime)

    with pytest.raises(RuntimeError, match="could not generate a valid RSA key"):
        generate_keypair(bits=512)

    assert MAX_KEYGEN_ATTEMPTS == 100
    assert len(calls) == 2 * MAX_KEYGEN_ATTEMPTS


def test_v4_keygen_rejects_wrong_modulus_bit_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A misbehaving gen_prime must abort keygen immediately, not be retried.

    gen_prime sets the top two bits of every prime, so p*q always has the
    requested bit length; the old ``continue`` was unreachable code that would
    have hidden a broken generator behind up to 100 retries.
    """

    p = gen_prime(255)
    q = gen_prime(255)
    while (
        p == q
        or egcd(65537, p - 1)[0] != 1
        or egcd(65537, q - 1)[0] != 1
    ):
        p = gen_prime(255)
        q = gen_prime(255)
    assert (p * q).bit_length() == 510

    calls: list[int] = []

    def fake_gen_prime(bits: int) -> int:
        calls.append(bits)
        return p if len(calls) % 2 == 1 else q

    monkeypatch.setattr(rsa, "gen_prime", fake_gen_prime)

    with pytest.raises(RuntimeError, match="gen_prime did not set the top two bits"):
        generate_keypair(bits=512)
    assert len(calls) == 2


@pytest.mark.parametrize(("bits", "k"), [(496, 62), (488, 61)])
def test_v4_emsa_minimum_modulus_boundary(bits: int, k: int) -> None:
    public, private = _manual_keypair(bits)
    assert public.n.bit_length() == bits
    assert _key_bytes(public.n) == k

    digest = hashlib.sha256(b"modulus boundary").digest()
    if k >= 62:
        signature = sign_digest(digest, private)
        assert len(signature) == k
        assert verify_digest(digest, signature, public) is True
    else:
        with pytest.raises(ValueError):
            sign_digest(digest, private)
        assert verify_digest(digest, b"\x00" * k, public) is False
        assert verify(b"modulus boundary", b"\x00" * k, public) is False


@pytest.mark.parametrize(
    "corruption",
    [
        pytest.param(lambda key: key._replace(n=key.n + 2), id="n"),
        pytest.param(lambda key: key._replace(q=key.q + 2), id="p-times-q"),
        pytest.param(
            lambda key: key._replace(qinv=(key.qinv + 1) % key.p),
            id="qinv",
        ),
        pytest.param(
            lambda key: key._replace(dp=(key.dp + 1) % (key.p - 1)),
            id="dp",
        ),
        pytest.param(
            lambda key: key._replace(dq=(key.dq + 1) % (key.q - 1)),
            id="dq",
        ),
    ],
)
def test_v4_corrupted_private_key_rejected(corruption) -> None:
    private = corruption(_textbook_private())
    digest = hashlib.sha256(b"corrupted key").digest()

    with pytest.raises(ValueError):
        decrypt(2790, private)
    with pytest.raises(ValueError):
        sign_digest(digest, private)


def test_v4_private_key_wrong_length_or_type_rejected() -> None:
    private = _textbook_private()
    digest = hashlib.sha256(b"length").digest()

    with pytest.raises(ValueError):
        decrypt(2790, tuple(private)[:6])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        decrypt(2790, tuple(private) + (1,))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        decrypt(2790, None)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        sign_digest(digest, tuple(private)[:6])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sign_digest(digest, None)  # type: ignore[arg-type]


@pytest.mark.parametrize("index", range(7))
def test_v4_private_key_rejects_non_int_fields(index: int) -> None:
    fields = list(_textbook_private())
    fields[index] = "not-an-int"

    with pytest.raises(TypeError):
        decrypt(2790, tuple(fields))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "public",
    [
        None,
        3233,
        (3233,),
        (3233, 17, 1),
        ("3233", 17),
        (3233, "17"),
        (1, 3),
        (3233, 2),
        (3233, True),
        (True, 17),
    ],
)
def test_v4_invalid_public_key_rejected(public: object) -> None:
    digest = hashlib.sha256(b"invalid public key").digest()

    with pytest.raises((TypeError, ValueError)):
        encrypt(65, public)  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        verify_digest(digest, b"\x00" * 64, public)  # type: ignore[arg-type]


def test_v4_bytes_like_inputs(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    message = bytearray(b"bytes-like message")
    digest_bytes = hashlib.sha256(bytes(message)).digest()
    digest = memoryview(digest_bytes)

    signature = sign(bytearray(message), private)
    assert message == bytearray(b"bytes-like message")
    assert verify(memoryview(bytes(message)), bytearray(signature), public)
    assert sign_digest(digest, private) == sign_digest(digest_bytes, private)
    assert verify_digest(digest, signature, public) is True


def test_v4_type_errors(
    rsa_key: tuple[PublicKey, PrivateKey],
) -> None:
    public, private = rsa_key
    digest = hashlib.sha256(b"types").digest()
    signature = sign(b"types", private)

    with pytest.raises(TypeError):
        sign("message", private)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify("message", signature, public)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify(b"types", "signature", public)  # type: ignore[arg-type]
    # The message type is validated before the signature gates, so a
    # non-bytes-like message raises even when the signature is malformed.
    with pytest.raises(TypeError):
        verify("message", b"\x00", public)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify("message", signature + b"\x00", public)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sign_digest("x" * 32, private)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_digest("x" * 32, signature, public)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_digest(digest, "signature", public)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        sign_digest(b"short", private)
    with pytest.raises(ValueError):
        verify_digest(b"short", signature, public)
    with pytest.raises(TypeError):
        decrypt(True, private)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        encrypt(False, public)  # type: ignore[arg-type]
