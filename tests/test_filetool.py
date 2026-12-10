"""V1–V4 tests for the P6 file tool (C6).

V1: official SHA-256 and HMAC vectors exercised through the file/CLI path,
    plus the exact CSE2 container layout.
V2: 200 random files cross-checked against ``hashlib``/``hmac`` and
    pycryptodome PKCS#1 v1.5 signatures in both directions.
V3: encrypt/decrypt round trips (0 … 64 KiB + 1, and 1 MB slow) and the
    ``all`` summary followed by decrypt and verify.
V4: every container region flipped, truncation, malformed headers, wrong
    keys, key separation, overwrite policy, atomic-output behaviour, key-file
    parsing and POSIX modes, plus subprocess CLI, interactive mode and
    ``.gitignore`` coverage.

Tests may use ``hashlib``, ``hmac``, ``subprocess`` and reference libraries;
the library may not.
"""

from __future__ import annotations

import hashlib
import hmac as stdlib_hmac
import os
import subprocess
import stat
import sys
from pathlib import Path

import pytest
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

import cse242crypto.filetool as filetool
from vectors import VECTORS, Vector

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Deterministic keys for the wrong-key container test: the outcome must not
# depend on the random session keys, or the test could flake on padding.
FIXED_AES = bytes(range(16))
FIXED_MAC = bytes(range(16, 48))


# ---------------------------------------------------------------------------
# Helpers and fixtures
# ---------------------------------------------------------------------------


def _vector(vector_id: str) -> Vector:
    for vector in VECTORS:
        if vector.id == vector_id:
            return vector
    raise AssertionError(f"missing test vector {vector_id!r}")


def _pattern(length: int) -> bytes:
    return bytes((index * 53 + 7) & 0xFF for index in range(length))


def _cli(
    args: list[object],
    cwd: Path,
    stdin: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run ``python -m cse242crypto`` from *cwd*, with the repo importable."""

    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        str(PROJECT_ROOT) if not existing else str(PROJECT_ROOT) + os.pathsep + existing
    )
    return subprocess.run(
        [sys.executable, "-m", "cse242crypto", *(str(arg) for arg in args)],
        cwd=str(cwd),
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
    )


@pytest.fixture(scope="session")
def key_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("p6-keys")
    filetool.generate_keys(directory, bits=512)
    return directory


@pytest.fixture(scope="session")
def reference_key(key_dir: Path) -> RSA.RsaKey:
    _, _, private, public = filetool.load_keys_dir(key_dir)
    return RSA.construct((private.n, public.e, private.d, private.p, private.q))


@pytest.fixture
def session_keys(
    key_dir: Path,
) -> tuple[bytes, bytes, object, object]:
    return filetool.load_keys_dir(key_dir)


# ---------------------------------------------------------------------------
# H1 — immutable decrypt snapshot
# ---------------------------------------------------------------------------


def _h1_container_pair(
    aes_key: bytes,
    mac_key: bytes,
    plaintext_a: bytes,
    plaintext_b: bytes,
) -> tuple[bytes, bytes]:
    """Build container A and container B with A's IV and valid PB ciphertext."""

    blob_a = _h1_build_container(aes_key, mac_key, plaintext_a)
    iv_a = blob_a[len(filetool.MAGIC) + 1 : filetool.HEADER_LEN]
    ciphertext_b = filetool.modes.cbc_encrypt(aes_key, iv_a, plaintext_b)
    blob_b = blob_a[:filetool.HEADER_LEN] + ciphertext_b + (b"\x00" * filetool.TAG_LEN)
    return blob_a, blob_b


def _h1_build_container(aes_key: bytes, mac_key: bytes, plaintext: bytes) -> bytes:
    iv = b"H1-SNAPSHOT-TEST"
    if len(iv) != filetool.IV_LEN:
        raise AssertionError("invalid test IV length")
    ciphertext = filetool.modes.cbc_encrypt(aes_key, iv, plaintext)
    header = filetool.MAGIC + bytes([filetool.VERSION]) + iv
    authenticator = filetool.mac.HMAC(mac_key)
    authenticator.update(header)
    authenticator.update(ciphertext)
    return header + ciphertext + authenticator.digest()


def _h1_install_after_auth_mutation(
    monkeypatch: pytest.MonkeyPatch,
    mutation,
) -> None:
    real_compare_digest = filetool.secrets.compare_digest
    fired = False

    def compare_digest(left: bytes, right: bytes) -> bool:
        nonlocal fired
        result = real_compare_digest(left, right)
        if result and not fired:
            fired = True
            mutation()
        return result

    monkeypatch.setattr(filetool.secrets, "compare_digest", compare_digest)


def _h1_extra_files(directory: Path, allowed: set[Path]) -> list[Path]:
    return [path for path in directory.iterdir() if path not in allowed]


def test_h1_path_replacement_after_auth(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aes_key, mac_key, _, _ = session_keys
    plaintext_a = b"snapshot plaintext AAA"
    plaintext_b = b"attacker plaintext BBB"
    blob_a, blob_b = _h1_container_pair(aes_key, mac_key, plaintext_a, plaintext_b)

    container = tmp_path / "container.enc"
    replacement = tmp_path / "replacement.enc"
    output = tmp_path / "output.bin"
    container.write_bytes(blob_a)
    replacement.write_bytes(blob_b)

    real_compare_digest = filetool.secrets.compare_digest
    fired = 0

    def replace_after_auth(left: bytes, right: bytes) -> bool:
        nonlocal fired
        result = real_compare_digest(left, right)
        if result and fired == 0:
            fired += 1
            before_stat = os.stat(container)
            os.replace(replacement, container)
            after_stat = os.stat(container)
            assert after_stat.st_ino != before_stat.st_ino
            assert container.read_bytes() == blob_b
        return result

    monkeypatch.setattr(filetool.secrets, "compare_digest", replace_after_auth)

    before_stat = os.stat(container)
    try:
        filetool.decrypt_file(container, output, aes_key, mac_key)
        decrypted = output.read_bytes()
    except filetool.FileToolError:
        decrypted = None

    after_stat = os.stat(container)
    path_bytes = container.read_bytes()
    assert fired == 1
    assert before_stat.st_ino != after_stat.st_ino
    assert path_bytes == blob_b
    assert decrypted != plaintext_b
    assert decrypted in (plaintext_a, None)

    assert _h1_extra_files(tmp_path, {container, output, replacement}) == []


def test_h1_in_place_mutation_after_auth(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aes_key, mac_key, _, _ = session_keys
    plaintext_a = b"in-place snapshot plaintext A"
    plaintext_b = b"in-place attacker plaintext B"
    blob_a, blob_b = _h1_container_pair(aes_key, mac_key, plaintext_a, plaintext_b)

    container = tmp_path / "container.enc"
    output = tmp_path / "output.bin"
    container.write_bytes(blob_a)

    ciphertext_b = blob_b[filetool.HEADER_LEN : -filetool.TAG_LEN]

    def mutate() -> None:
        with open(container, "r+b") as handle:
            handle.seek(filetool.HEADER_LEN)
            handle.write(ciphertext_b)

    _h1_install_after_auth_mutation(monkeypatch, mutate)

    try:
        filetool.decrypt_file(container, output, aes_key, mac_key)
        assert output.read_bytes() == plaintext_a
    except filetool.FileToolError:
        pass

    assert _h1_extra_files(tmp_path, {container, output}) == []


def test_h1_symlink_retarget_after_auth(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aes_key, mac_key, _, _ = session_keys
    plaintext_a = b"symlink snapshot plaintext A"
    plaintext_b = b"symlink attacker plaintext B"
    blob_a, blob_b = _h1_container_pair(aes_key, mac_key, plaintext_a, plaintext_b)

    container_a = tmp_path / "container-a.enc"
    container_b = tmp_path / "container-b.enc"
    symlink = tmp_path / "container.enc"
    output = tmp_path / "output.bin"
    container_a.write_bytes(blob_a)
    container_b.write_bytes(blob_b)
    symlink.symlink_to(container_a)

    def retarget() -> None:
        symlink.unlink()
        symlink.symlink_to(container_b)

    _h1_install_after_auth_mutation(monkeypatch, retarget)

    try:
        filetool.decrypt_file(symlink, output, aes_key, mac_key)
        assert output.read_bytes() == plaintext_a
    except filetool.FileToolError:
        pass

    assert _h1_extra_files(
        tmp_path, {container_a, container_b, symlink, output}
    ) == []


def test_h1_auth_failure_preserves_existing_output(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
) -> None:
    aes_key, mac_key, _, _ = session_keys
    wrong_mac_key = bytes((mac_byte ^ 0xFF) for mac_byte in mac_key)
    plaintext = b"authenticated data"
    container = tmp_path / "container.enc"
    output = tmp_path / "output.bin"
    sentinel = b"preserve this existing output"

    iv = b"H1-FAIL-AUTH-!"
    if len(iv) != filetool.IV_LEN:
        iv = bytes(range(filetool.IV_LEN))
    ciphertext = filetool.modes.cbc_encrypt(aes_key, iv, plaintext)
    header = filetool.MAGIC + bytes([filetool.VERSION]) + iv
    authenticator = filetool.mac.HMAC(mac_key)
    authenticator.update(header)
    authenticator.update(ciphertext)
    container.write_bytes(header + ciphertext + authenticator.digest())
    output.write_bytes(sentinel)

    with pytest.raises(filetool.FileToolError, match="authentication failed"):
        filetool.decrypt_file(container, output, aes_key, wrong_mac_key)

    assert output.read_bytes() == sentinel
    assert set(tmp_path.iterdir()) == {container, output}


def test_h1_invalid_header_rejected_before_body_read(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aes_key, mac_key, _, _ = session_keys

    class ForbiddenHMAC:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("HMAC was constructed for an invalid header")

    monkeypatch.setattr(filetool.mac, "HMAC", ForbiddenHMAC)

    bad_magic = tmp_path / "bad-magic.enc"
    bad_magic.write_bytes(
        b"XXXX" + bytes([filetool.VERSION]) + (b"\x00" * 16)
        + (b"\x00" * 32) + (b"\x00" * filetool.TAG_LEN)
    )
    with pytest.raises(filetool.FileToolError, match="bad magic"):
        filetool.decrypt_file(bad_magic, tmp_path / "bad-magic.out", aes_key, mac_key)

    bad_version = tmp_path / "bad-version.enc"
    bad_version.write_bytes(
        filetool.MAGIC + b"\xFF" + (b"\x00" * 16)
        + (b"\x00" * 32) + (b"\x00" * filetool.TAG_LEN)
    )
    with pytest.raises(filetool.FileToolError, match="unsupported container version"):
        filetool.decrypt_file(bad_version, tmp_path / "bad-version.out", aes_key, mac_key)


# ---------------------------------------------------------------------------
# H2 — secure atomic output staging
# ---------------------------------------------------------------------------


def test_h2_secret_output_mode_0600_under_umask_zero(
    tmp_path: Path,
) -> None:
    """CHARACTERIZATION/EXPECTED PASS: mode 0600 should be explicit for secrets.

    This test is expected to FAIL on the current decrypted-output call because
    decrypt_file currently calls _atomic_write with the default 0644 mode.
    """

    destination = tmp_path / "secret.bin"

    real_umask = os.umask(0)
    try:
        filetool._atomic_write(destination, b"secret", 0o600)
    finally:
        os.umask(real_umask)

    assert destination.stat().st_mode & 0o777 == 0o600


def test_h2_public_output_honors_umask(
    tmp_path: Path,
) -> None:
    """CHARACTERIZATION/EXPECTED PASS: public outputs keep umask behavior."""

    destination = tmp_path / "public.bin"

    real_umask = os.umask(0)
    try:
        filetool._atomic_write(destination, b"public", 0o644)
    finally:
        os.umask(real_umask)

    assert destination.stat().st_mode & 0o777 == 0o644


def test_h2_preplanted_collision_is_not_followed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """EXPECTED PASS: O_EXCL should make collision handling retain old bytes."""

    destination = tmp_path / "collision.bin"
    destination.write_bytes(b"old destination")
    base = destination.name
    predicted = tmp_path / f".{base}.tmp-{'00' * 8}"

    real_token_hex = filetool.secrets.token_hex

    calls = 0

    def fixed_token_hex(length: int) -> str:
        nonlocal calls
        assert length == 8
        calls += 1
        if calls == 1:
            return "00" * 8
        return f"{calls:016x}"

    monkeypatch.setattr(filetool.secrets, "token_hex", fixed_token_hex)

    predicted.write_bytes(b"attacker data")

    filetool._atomic_write(destination, b"new data", 0o600)

    assert destination.read_bytes() == b"new data"
    assert predicted.read_bytes() == b"attacker data"


def test_h2_destination_symlink_target_is_not_modified(
    tmp_path: Path,
) -> None:
    """CHARACTERIZATION/EXPECTED PASS: os.replace should replace the symlink entry."""

    target = tmp_path / "target.bin"
    target.write_bytes(b"target remains")
    symlink = tmp_path / "output.bin"
    symlink.symlink_to(target)

    filetool._atomic_write(symlink, b"replacement", 0o644)

    assert symlink.is_file()
    assert not symlink.is_symlink()
    assert symlink.read_bytes() == b"replacement"
    assert target.read_bytes() == b"target remains"


def test_h2_destination_directory_creates_no_temp(
    tmp_path: Path,
) -> None:
    """CHARACTERIZATION/EXPECTED PASS: replace of a directory should fail cleanly."""

    destination = tmp_path / "output-dir"
    destination.mkdir()

    with pytest.raises(filetool.FileToolError):
        filetool._atomic_write(destination, b"data", 0o644)

    assert destination.is_dir()
    assert list(tmp_path.iterdir()) == [destination]


@pytest.mark.parametrize("failure", ["write", "fsync", "replace"])
def test_h2_write_failure_preserves_destination_and_removes_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """EXPECTED FAIL for write/fsync/replace gaps if monkeypatched real attribute."""

    destination = tmp_path / "existing.bin"
    destination.write_bytes(b"previous")

    if failure == "write":
        real_fdopen = filetool.os.fdopen

        class FailingHandle:
            def __enter__(self) -> "FailingHandle":
                return self

            def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
                return None

            def write(self, data: bytes) -> int:
                raise OSError("injected write failure")

            def flush(self) -> None:
                return None

            def fileno(self) -> int:
                raise AssertionError("fileno should not be reached")

        def failing_fdopen(*args: object, **kwargs: object) -> FailingHandle:
            return FailingHandle()

        monkeypatch.setattr(filetool.os, "fdopen", failing_fdopen)
    elif failure == "fsync":
        real_fsync = filetool.os.fsync

        def failing_fsync(fd: int) -> None:
            raise OSError("injected fsync failure")

        monkeypatch.setattr(filetool.os, "fsync", failing_fsync)
    else:
        real_replace = filetool.os.replace

        def failing_replace(source: str, target: str) -> None:
            raise OSError("injected replace failure")

        monkeypatch.setattr(filetool.os, "replace", failing_replace)

    with pytest.raises(filetool.FileToolError):
        filetool._atomic_write(destination, b"new data", 0o644)

    assert destination.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [destination]


def test_h2_file_and_directory_fsync_after_rename(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """EXPECTED FAIL: current code fsyncs file but not parent directory."""

    destination = tmp_path / "fsync.bin"
    real_fsync = filetool.os.fsync
    calls: list[tuple[str, int]] = []

    def recording_fsync(fd: int) -> None:
        calls.append(("fsync", fd))
        real_fsync(fd)

    monkeypatch.setattr(filetool.os, "fsync", recording_fsync)

    filetool._atomic_write(destination, b"durable", 0o644)

    assert destination.read_bytes() == b"durable"
    assert len(calls) >= 2


def test_h2_decrypt_output_is_mode_0600_under_umask_zero(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
) -> None:
    """EXPECTED FAIL: decrypt currently uses _atomic_write's 0644 default."""

    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    source.write_bytes(b"mode zero")
    container = tmp_path / "plain.enc"
    output = tmp_path / "plain.out"
    filetool.encrypt_file(source, container, aes_key, mac_key)

    previous_umask = os.umask(0)
    try:
        filetool.decrypt_file(container, output, aes_key, mac_key)
    finally:
        os.umask(previous_umask)

    assert output.read_bytes() == b"mode zero"
    assert stat.S_IMODE(os.stat(output).st_mode) == 0o600


def test_h2_decrypt_output_is_mode_0600_under_umask_077(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
) -> None:
    """EXPECTED PASS: the default 0644 is masked to 0600 by umask 077."""

    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    source.write_bytes(b"mode restrictive")
    container = tmp_path / "plain.enc"
    output = tmp_path / "plain.out"
    filetool.encrypt_file(source, container, aes_key, mac_key)

    previous_umask = os.umask(0o077)
    try:
        filetool.decrypt_file(container, output, aes_key, mac_key)
    finally:
        os.umask(previous_umask)

    assert output.read_bytes() == b"mode restrictive"
    assert stat.S_IMODE(os.stat(output).st_mode) == 0o600


def test_h2_cli_decrypt_output_is_mode_0600_under_umask_zero(
    tmp_path: Path,
    key_dir: Path,
    session_keys: tuple[bytes, bytes, object, object],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """EXPECTED FAIL: CLI decrypt delegates to decrypt_file's default mode."""

    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    source.write_bytes(b"cli mode zero")
    container = tmp_path / "plain.enc"
    output = tmp_path / "plain.out"
    filetool.encrypt_file(source, container, aes_key, mac_key)

    previous_umask = os.umask(0)
    try:
        result = filetool.main(
            ["decrypt", str(container), "--keys", str(key_dir), "-o", str(output)]
        )
    finally:
        os.umask(previous_umask)
    capsys.readouterr()

    assert result == 0
    assert output.read_bytes() == b"cli mode zero"
    assert stat.S_IMODE(os.stat(output).st_mode) == 0o600


def test_h2_directory_fsync_failure_does_not_fail_or_corrupt_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """EXPECTED FAIL: directory fsync OSError currently becomes FileToolError."""

    destination = tmp_path / "fsync-dir-error.bin"
    real_fsync = filetool.os.fsync

    def fail_directory_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("injected directory fsync failure")
        real_fsync(fd)

    monkeypatch.setattr(filetool.os, "fsync", fail_directory_fsync)

    filetool._atomic_write(destination, b"new bytes", 0o644)

    assert destination.read_bytes() == b"new bytes"
    assert list(tmp_path.iterdir()) == [destination]


def test_h2_directory_open_failure_does_not_fail_or_corrupt_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """EXPECTED FAIL: directory open OSError currently becomes FileToolError."""

    destination = tmp_path / "directory-open-error.bin"
    real_open = filetool.os.open
    parent = os.fspath(tmp_path)

    def fail_directory_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if os.fspath(path) == parent:
            raise OSError("injected directory open failure")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(filetool.os, "open", fail_directory_open)

    filetool._atomic_write(destination, b"new bytes", 0o644)

    assert destination.read_bytes() == b"new bytes"
    assert list(tmp_path.iterdir()) == [destination]


# ---------------------------------------------------------------------------
# V1 — official vectors and container layout
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("vector_id", "content"),
    [("V1-SHA256-EMPTY", b""), ("V1-SHA256-ABC", b"abc")],
)
def test_v1_hash_matches_official_vectors(
    tmp_path: Path, vector_id: str, content: bytes
) -> None:
    payload = _vector(vector_id).payload
    path = tmp_path / "input.bin"
    path.write_bytes(content)

    assert filetool.hash_file(path).hex() == payload["digest"]


def test_v1_hmac_matches_rfc4231_case1(tmp_path: Path) -> None:
    payload = _vector("V1-HMAC-RFC4231-1").payload
    key = bytes.fromhex(str(payload["key"]))
    message = bytes.fromhex(str(payload["message"]))
    msg_path = tmp_path / "message.bin"
    key_path = tmp_path / "mac.hex"
    msg_path.write_bytes(message)
    key_path.write_text(str(payload["key"]) + "\n")

    assert filetool.hmac_file(msg_path, key).hex() == payload["digest"]

    result = _cli(["hmac", "message.bin", "--mackey", "mac.hex"], cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == payload["digest"]


def test_v1_container_layout(
    tmp_path: Path, session_keys: tuple[bytes, bytes, object, object]
) -> None:
    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    source.write_bytes(b"layout")
    container = tmp_path / "plain.enc"

    filetool.encrypt_file(source, container, aes_key, mac_key)
    blob = container.read_bytes()

    assert blob[:4] == filetool.MAGIC == b"CSE2"
    assert blob[4] == filetool.VERSION == 1
    assert filetool.HEADER_LEN == 21
    assert filetool.TAG_LEN == 32
    assert len(blob) == 21 + 16 + 32
    ciphertext = blob[filetool.HEADER_LEN : -filetool.TAG_LEN]
    assert len(ciphertext) == 16
    assert len(ciphertext) % 16 == 0

    tag = blob[-filetool.TAG_LEN :]
    expected = stdlib_hmac.new(mac_key, blob[: -filetool.TAG_LEN], hashlib.sha256).digest()
    assert tag == expected
    assert blob[5:21] != b"\x00" * 16


# ---------------------------------------------------------------------------
# V2 — random cross-checks against reference libraries
# ---------------------------------------------------------------------------


def test_v2_hash_and_hmac_match_reference(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
) -> None:
    _, mac_key, _, _ = session_keys
    path = tmp_path / "random.bin"

    for _ in range(200):
        data = os.urandom(int.from_bytes(os.urandom(2), "big") % 5001)
        path.write_bytes(data)

        assert filetool.hash_file(path) == hashlib.sha256(data).digest()
        assert (
            filetool.hmac_file(path, mac_key)
            == stdlib_hmac.new(mac_key, data, hashlib.sha256).digest()
        )


def test_v2_signatures_match_pycryptodome_both_directions(
    tmp_path: Path,
    key_dir: Path,
    reference_key: RSA.RsaKey,
) -> None:
    _, _, private, public = filetool.load_keys_dir(key_dir)
    signer = pkcs1_15.new(reference_key)
    verifier = pkcs1_15.new(reference_key.publickey())
    path = tmp_path / "random.bin"
    signature_path = tmp_path / "ref.sig"

    for _ in range(200):
        data = os.urandom(int.from_bytes(os.urandom(2), "big") % 5001)
        path.write_bytes(data)

        ours = filetool.sign_file(path, private)
        assert verifier.verify(SHA256.new(data), ours) is None

        reference = signer.sign(SHA256.new(data))
        signature_path.write_bytes(reference)
        assert filetool.verify_file(path, signature_path, public) is True


# ---------------------------------------------------------------------------
# V3 — round trips and the ``all`` workflow
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 64 * 1024, 64 * 1024 + 1])
def test_v3_encrypt_decrypt_roundtrip(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    size: int,
) -> None:
    aes_key, mac_key, _, _ = session_keys
    data = _pattern(size)
    source = tmp_path / "source.bin"
    container = tmp_path / "source.enc"
    restored = tmp_path / "restored.bin"
    source.write_bytes(data)

    filetool.encrypt_file(source, container, aes_key, mac_key)
    padded = (size // 16 + 1) * 16
    assert len(container.read_bytes()) == filetool.HEADER_LEN + padded + filetool.TAG_LEN

    filetool.decrypt_file(container, restored, aes_key, mac_key)
    assert restored.read_bytes() == data


@pytest.mark.slow
def test_v3_one_megabyte_roundtrip(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
) -> None:
    aes_key, mac_key, _, _ = session_keys
    data = _pattern(1024 * 1024)
    source = tmp_path / "big.bin"
    container = tmp_path / "big.enc"
    restored = tmp_path / "big.out"
    source.write_bytes(data)

    filetool.encrypt_file(source, container, aes_key, mac_key)
    filetool.decrypt_file(container, restored, aes_key, mac_key)
    assert restored.read_bytes() == data


def test_v3_all_then_decrypt_and_verify(tmp_path: Path, key_dir: Path) -> None:
    data = _pattern(1000)
    (tmp_path / "file.bin").write_bytes(data)

    result = _cli(["all", "file.bin", "--keys", key_dir], cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "sha256:" in result.stdout
    assert "hmac-sha256:" in result.stdout
    assert "signature check: VALID" in result.stdout
    assert (tmp_path / "file.bin.enc").is_file()
    assert (tmp_path / "file.bin.sig").is_file()

    restored = _cli(["decrypt", "file.bin.enc", "--keys", key_dir], cwd=tmp_path)
    assert restored.returncode == 0, restored.stderr
    assert (tmp_path / "file.bin.dec").read_bytes() == data

    verified = _cli(
        ["verify", "file.bin", "file.bin.sig", "--pub", key_dir / "rsa_public.key"],
        cwd=tmp_path,
    )
    assert verified.returncode == 0
    assert verified.stdout.strip() == "VALID"


def test_v3_decrypt_default_name_never_original(tmp_path: Path, key_dir: Path) -> None:
    (tmp_path / "doc.bin").write_bytes(b"default output name")
    assert _cli(["encrypt", "doc.bin", "--keys", key_dir], cwd=tmp_path).returncode == 0
    assert _cli(["decrypt", "doc.bin.enc", "--keys", key_dir], cwd=tmp_path).returncode == 0

    assert (tmp_path / "doc.bin.dec").is_file()
    assert (tmp_path / "doc.bin.dec").read_bytes() == b"default output name"


# ---------------------------------------------------------------------------
# V4 — tampering, malformed inputs, keys and CLI behaviour
# ---------------------------------------------------------------------------

_REGIONS = [
    "magic-first",
    "magic-last",
    "version",
    "iv-first",
    "iv-last",
    "ciphertext-first",
    "ciphertext-last",
    "tag-first",
    "tag-last",
]


@pytest.mark.parametrize("region", _REGIONS)
def test_v4_bit_flip_in_every_region_rejected(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    region: str,
) -> None:
    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    container = tmp_path / "plain.enc"
    source.write_bytes(b"tamper me " * 10)
    filetool.encrypt_file(source, container, aes_key, mac_key)

    blob = bytearray(container.read_bytes())
    size = len(blob)
    offsets = {
        "magic-first": 0,
        "magic-last": 3,
        "version": 4,
        "iv-first": 5,
        "iv-last": 20,
        "ciphertext-first": filetool.HEADER_LEN,
        "ciphertext-last": size - filetool.TAG_LEN - 1,
        "tag-first": size - filetool.TAG_LEN,
        "tag-last": size - 1,
    }
    blob[offsets[region]] ^= 0x01

    corrupted = tmp_path / "corrupted.enc"
    corrupted.write_bytes(bytes(blob))
    output = tmp_path / "output.bin"

    with pytest.raises(filetool.FileToolError):
        filetool.decrypt_file(corrupted, output, aes_key, mac_key)
    assert not output.exists()


@pytest.mark.parametrize("cut", [1, 16, 33])
def test_v4_truncated_container_rejected(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    cut: int,
) -> None:
    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    container = tmp_path / "plain.enc"
    source.write_bytes(_pattern(100))
    filetool.encrypt_file(source, container, aes_key, mac_key)

    truncated = tmp_path / "truncated.enc"
    truncated.write_bytes(container.read_bytes()[:-cut])
    output = tmp_path / "out.bin"

    with pytest.raises(filetool.FileToolError):
        filetool.decrypt_file(truncated, output, aes_key, mac_key)
    assert not output.exists()


def test_v4_empty_short_and_wrong_magic_rejected(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
) -> None:
    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    container = tmp_path / "plain.enc"
    source.write_bytes(b"header checks")
    filetool.encrypt_file(source, container, aes_key, mac_key)
    good = container.read_bytes()

    cases = {
        "empty.enc": b"",
        "short.enc": b"CSE2" + b"\x01",
        "magic.enc": b"XXXX" + good[4:],
        "version.enc": good[:4] + b"\x02" + good[5:],
    }
    for name, blob in cases.items():
        path = tmp_path / name
        path.write_bytes(blob)
        output = tmp_path / f"{name}.out"
        with pytest.raises(filetool.FileToolError):
            filetool.decrypt_file(path, output, aes_key, mac_key)
        assert not output.exists()


def test_v4_tag_is_verified_before_decryption(
    tmp_path: Path,
    session_keys: tuple[bytes, bytes, object, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bad tag must be rejected without ever calling CBC decryption."""

    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    container = tmp_path / "plain.enc"
    source.write_bytes(b"order matters")
    filetool.encrypt_file(source, container, aes_key, mac_key)

    blob = bytearray(container.read_bytes())
    blob[-1] ^= 0x01
    corrupted = tmp_path / "corrupted.enc"
    corrupted.write_bytes(bytes(blob))

    calls: list[int] = []
    real_decrypt = filetool.modes.cbc_decrypt

    def spy(*args: object, **kwargs: object) -> bytes:
        calls.append(1)
        return real_decrypt(*args, **kwargs)

    monkeypatch.setattr(filetool.modes, "cbc_decrypt", spy)

    with pytest.raises(filetool.FileToolError):
        filetool.decrypt_file(corrupted, tmp_path / "out.bin", aes_key, mac_key)
    assert calls == []


def test_v4_wrong_aes_key_rejected(tmp_path: Path) -> None:
    source = tmp_path / "plain.bin"
    container = tmp_path / "plain.enc"
    output = tmp_path / "out.bin"
    source.write_bytes(b"wrong AES key container")

    filetool.encrypt_file(source, container, FIXED_AES, FIXED_MAC)
    with pytest.raises(filetool.FileToolError):
        filetool.decrypt_file(container, output, bytes([0xFF]) * 16, FIXED_MAC)
    assert not output.exists()


def test_v4_wrong_mac_key_rejected(tmp_path: Path) -> None:
    source = tmp_path / "plain.bin"
    container = tmp_path / "plain.enc"
    output = tmp_path / "out.bin"
    source.write_bytes(b"wrong MAC key container")

    filetool.encrypt_file(source, container, FIXED_AES, FIXED_MAC)
    with pytest.raises(filetool.FileToolError, match="authentication"):
        filetool.decrypt_file(container, output, FIXED_AES, bytes([0xAA]) * 32)
    assert not output.exists()


def test_v4_key_separation_refused(tmp_path: Path) -> None:
    aes_key = bytes(range(16))

    with pytest.raises(filetool.FileToolError, match="different"):
        filetool.check_key_separation(aes_key, aes_key)
    with pytest.raises(filetool.FileToolError, match="different"):
        filetool.check_key_separation(aes_key, aes_key + b"\x00" * 16)
    filetool.check_key_separation(aes_key, bytes([0xFF]) * 32)


def test_v4_key_separation_refused_by_cli(tmp_path: Path, key_dir: Path) -> None:
    aes_hex = (key_dir / "aes.key").read_text().strip()
    working = tmp_path / "keys"
    working.mkdir()
    for name in ("aes.key", "rsa_private.key", "rsa_public.key"):
        (working / name).write_text((key_dir / name).read_text())
    (working / "mac.key").write_text(aes_hex + "00" * 16)
    (tmp_path / "file.bin").write_bytes(b"key reuse")

    result = _cli(["encrypt", "file.bin", "--keys", working], cwd=tmp_path)
    assert result.returncode == 1
    assert result.stderr.startswith("error:")
    assert "different" in result.stderr
    assert "Traceback" not in result.stderr


def test_v4_encrypting_twice_uses_different_ivs(
    tmp_path: Path, session_keys: tuple[bytes, bytes, object, object]
) -> None:
    aes_key, mac_key, _, _ = session_keys
    source = tmp_path / "plain.bin"
    first = tmp_path / "first.enc"
    second = tmp_path / "second.enc"
    source.write_bytes(b"same plaintext")

    filetool.encrypt_file(source, first, aes_key, mac_key)
    filetool.encrypt_file(source, second, aes_key, mac_key)
    blob_one = first.read_bytes()
    blob_two = second.read_bytes()

    assert blob_one[5:21] != blob_two[5:21]
    assert blob_one != blob_two


def test_v4_input_equals_output_refused(
    tmp_path: Path,
    key_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "same.bin"
    path.write_bytes(b"in place")

    code = filetool.main(
        ["encrypt", str(path), "--keys", str(key_dir), "-o", str(path)]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.err.startswith("error:")
    assert "differ" in captured.err
    assert path.read_bytes() == b"in place"


def test_v4_directory_as_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = filetool.main(["hash", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "directory" in captured.err


def test_v4_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = filetool.main(["hash", str(tmp_path / "nope.bin")])
    captured = capsys.readouterr()
    assert code == 1
    assert "not found" in captured.err


def test_v4_missing_key_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "file.bin"
    path.write_bytes(b"x")

    code = filetool.main(["hmac", str(path), "--mackey", str(tmp_path / "no.key")])
    captured = capsys.readouterr()
    assert code == 1
    assert "not found" in captured.err


def test_v4_corrupt_key_files(tmp_path: Path) -> None:
    bad_hex = tmp_path / "bad-hex.key"
    short_aes = tmp_path / "short.key"
    empty = tmp_path / "empty.key"
    bad_public = tmp_path / "bad-public.key"
    unknown_public = tmp_path / "unknown-public.key"
    bad_private = tmp_path / "bad-private.key"

    bad_hex.write_text("zz\n")
    short_aes.write_text("00" * 15 + "\n")
    empty.write_text("")
    bad_public.write_text("n = 0100\n")
    unknown_public.write_text("n = 0100\ne = 03\nx = 01\n")
    bad_private.write_text("n = 0100\n")

    with pytest.raises(filetool.FileToolError, match="hex"):
        filetool.load_aes_key(bad_hex)
    with pytest.raises(filetool.FileToolError, match="16 bytes"):
        filetool.load_aes_key(short_aes)
    with pytest.raises(filetool.FileToolError, match="empty"):
        filetool.load_aes_key(empty)
    with pytest.raises(filetool.FileToolError, match="field"):
        filetool.load_public_key(bad_public)
    with pytest.raises(filetool.FileToolError, match="unknown"):
        filetool.load_public_key(unknown_public)
    with pytest.raises(filetool.FileToolError, match="field"):
        filetool.load_private_key(bad_private)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_v4_secret_key_files_are_mode_0600(key_dir: Path) -> None:
    for name in ("aes.key", "mac.key", "rsa_private.key"):
        mode = os.stat(key_dir / name).st_mode & 0o777
        assert mode == 0o600, f"{name} has mode {oct(mode)}"


def test_v4_keygen_refuses_to_overwrite(tmp_path: Path) -> None:
    directory = tmp_path / "keys"
    filetool.generate_keys(directory, bits=512)

    with pytest.raises(filetool.FileToolError, match="overwrite|exists"):
        filetool.generate_keys(directory, bits=512)

    filetool.generate_keys(directory, bits=512, force=True)
    assert (directory / "rsa_public.key").is_file()


def test_v4_modified_file_fails_verify_original_passes(
    tmp_path: Path, key_dir: Path
) -> None:
    _, _, private, public = filetool.load_keys_dir(key_dir)
    path = tmp_path / "message.bin"
    signature_path = tmp_path / "message.sig"
    path.write_bytes(b"original message")
    signature_path.write_bytes(filetool.sign_file(path, private))

    assert filetool.verify_file(path, signature_path, public) is True

    path.write_bytes(b"original messagf")
    assert filetool.verify_file(path, signature_path, public) is False


def test_v4_signature_from_another_key_fails(
    tmp_path: Path, key_dir: Path
) -> None:
    other_dir = tmp_path / "other-keys"
    filetool.generate_keys(other_dir, bits=512)
    _, _, private, _ = filetool.load_keys_dir(key_dir)
    _, _, _, other_public = filetool.load_keys_dir(other_dir)
    path = tmp_path / "message.bin"
    signature_path = tmp_path / "message.sig"
    path.write_bytes(b"signed with one key")
    signature_path.write_bytes(filetool.sign_file(path, private))

    assert filetool.verify_file(path, signature_path, other_public) is False


def test_v4_verify_prints_invalid_and_exits_1(
    tmp_path: Path, key_dir: Path
) -> None:
    (tmp_path / "file.bin").write_bytes(b"verify me")
    assert _cli(["sign", "file.bin", "--priv", key_dir / "rsa_private.key"], cwd=tmp_path).returncode == 0
    (tmp_path / "file.bin").write_bytes(b"verify mf")

    result = _cli(
        ["verify", "file.bin", "file.bin.sig", "--pub", key_dir / "rsa_public.key"],
        cwd=tmp_path,
    )
    assert result.returncode == 1
    assert result.stdout.strip() == "INVALID"


# ---------------------------------------------------------------------------
# CLI, interactive mode and repository hygiene
# ---------------------------------------------------------------------------


def test_cli_full_workflow(tmp_path: Path) -> None:
    (tmp_path / "msg.bin").write_bytes(b"full CLI workflow")
    key_dir = tmp_path / "keys"

    keygen = _cli(["keygen", "--out", key_dir, "--bits", "512"], cwd=tmp_path)
    assert keygen.returncode == 0, keygen.stderr
    for name in ("aes.key", "mac.key", "rsa_private.key", "rsa_public.key"):
        assert (key_dir / name).is_file()

    encrypted = _cli(["encrypt", "msg.bin", "--keys", key_dir], cwd=tmp_path)
    assert encrypted.returncode == 0, encrypted.stderr
    assert (tmp_path / "msg.bin.enc").is_file()

    decrypted = _cli(["decrypt", "msg.bin.enc", "--keys", key_dir], cwd=tmp_path)
    assert decrypted.returncode == 0, decrypted.stderr
    assert (tmp_path / "msg.bin.dec").read_bytes() == b"full CLI workflow"

    hashed = _cli(["hash", "msg.bin"], cwd=tmp_path)
    assert hashed.returncode == 0
    assert hashed.stdout.strip() == hashlib.sha256(b"full CLI workflow").hexdigest()

    macked = _cli(["hmac", "msg.bin", "--mackey", key_dir / "mac.key"], cwd=tmp_path)
    assert macked.returncode == 0
    mac_key = bytes.fromhex((key_dir / "mac.key").read_text().strip())
    expected = stdlib_hmac.new(mac_key, b"full CLI workflow", hashlib.sha256).hexdigest()
    assert macked.stdout.strip() == expected

    signed = _cli(["sign", "msg.bin", "--priv", key_dir / "rsa_private.key"], cwd=tmp_path)
    assert signed.returncode == 0, signed.stderr
    assert (tmp_path / "msg.bin.sig").is_file()

    verified = _cli(
        ["verify", "msg.bin", "msg.bin.sig", "--pub", key_dir / "rsa_public.key"],
        cwd=tmp_path,
    )
    assert verified.returncode == 0
    assert verified.stdout.strip() == "VALID"


def test_cli_error_prefix_and_no_traceback(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    assert _cli(["keygen", "--out", key_dir, "--bits", "512"], cwd=tmp_path).returncode == 0
    (tmp_path / "bad.enc").write_bytes(b"not a container")
    (tmp_path / "file.bin").write_bytes(b"data")

    commands = [
        ["hash", "missing.bin"],
        ["encrypt", "missing.bin", "--keys", key_dir],
        ["decrypt", "bad.enc", "--keys", key_dir],
        ["hmac", "file.bin", "--mackey", "missing.key"],
        ["verify", "file.bin", "missing.sig", "--pub", key_dir / "rsa_public.key"],
        ["encrypt", "file.bin", "--keys", tmp_path / "missing-keys"],
    ]
    for command in commands:
        result = _cli(command, cwd=tmp_path)
        assert result.returncode == 1, command
        assert result.stderr.startswith("error:"), command
        assert "Traceback" not in result.stderr, command
        assert result.stdout == "", command


def test_cli_exit_codes(tmp_path: Path) -> None:
    (tmp_path / "file.bin").write_bytes(b"exit codes")

    ok = _cli(["hash", "file.bin"], cwd=tmp_path)
    assert ok.returncode == 0

    user_error = _cli(["hash", "missing.bin"], cwd=tmp_path)
    assert user_error.returncode == 1

    usage_error = _cli(["hash"], cwd=tmp_path)
    assert usage_error.returncode == 2
    assert "usage:" in usage_error.stderr


def test_cli_interactive_with_existing_keys(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    assert _cli(["keygen", "--out", key_dir, "--bits", "512"], cwd=tmp_path).returncode == 0
    (tmp_path / "guarded.bin").write_bytes(b"interactive file")

    result = _cli([], cwd=tmp_path, stdin="guarded.bin\n")

    assert result.returncode == 0, result.stderr
    assert "File name to protect:" in result.stdout
    assert (tmp_path / "guarded.bin.enc").is_file()
    assert (tmp_path / "guarded.bin.sig").is_file()


def test_cli_interactive_no_keys_answer_n(tmp_path: Path) -> None:
    (tmp_path / "guarded.bin").write_bytes(b"interactive file")

    result = _cli([], cwd=tmp_path, stdin="guarded.bin\nn\n")

    assert result.returncode == 1
    assert "File name to protect:" in result.stdout
    assert "keys" in result.stderr.lower()
    assert not (tmp_path / "keys").exists()
    assert not (tmp_path / "guarded.bin.enc").exists()


@pytest.mark.slow
def test_cli_interactive_no_keys_answer_y_generates(tmp_path: Path) -> None:
    (tmp_path / "guarded.bin").write_bytes(b"interactive file")

    result = _cli([], cwd=tmp_path, stdin="guarded.bin\ny\n")

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "keys" / "rsa_private.key").is_file()
    assert (tmp_path / "guarded.bin.enc").is_file()
    assert "signature check: VALID" in result.stdout


def test_cli_runs_from_a_different_working_directory(tmp_path: Path) -> None:
    data = b"different cwd"
    target = tmp_path / "target.bin"
    target.write_bytes(data)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    result = _cli(["hash", target], cwd=elsewhere)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == hashlib.sha256(data).hexdigest()


def test_gitignore_covers_generated_artifacts(project_root: Path) -> None:
    patterns = {
        line.strip()
        for line in (project_root / ".gitignore").read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }

    for pattern in ("keys/", "*.key", "*.enc", "*.sig", "*.dec"):
        assert pattern in patterns, f"missing .gitignore pattern {pattern!r}"
