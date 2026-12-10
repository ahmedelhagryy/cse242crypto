"""P6 file tool: an encrypt-then-MAC container, hashing, signing and a CLI.

The command line is ``python -m cse242crypto <command>``; see ``README.md``
for the demo.  Everything is built from this package only:

* ``modes.cbc_encrypt`` / ``cbc_decrypt`` — AES-128-CBC with PKCS#7 padding
  (SP 800-38A Section 6.2, RFC 5652 Section 6.3).
* ``sha256.SHA256`` — incremental hashing (FIPS 180-4).
* ``mac.HMAC`` — incremental HMAC-SHA256 (RFC 2104).
* ``rsa.sign_digest`` / ``verify_digest`` — PKCS#1 v1.5 signatures
  (RFC 8017 Sections 8.2 and 9.2).

Container layout (all lengths in bytes)::

    "CSE2" | version (1) | IV (16) | ciphertext (n * 16) | tag (32)

``tag = HMAC-SHA256(mac_key, "CSE2" || version || IV || ciphertext)``, so the
tag authenticates the header as well as the ciphertext.  This is
encrypt-then-MAC: the receiver verifies the tag first and only then decrypts.

Security notes:

* The AES key and the MAC key must be independent.  Reusing one key for both
  is refused, and so is a MAC key that merely starts with the AES key.
* ``secrets.compare_digest`` compares the tag, matching the policy already
  used in ``rsa.py``; no private helper is imported from another module.
* Because the tag is checked before CBC decryption, a corrupted container is
  rejected without ever reaching the padding check.  That is what keeps the
  CBC padding-oracle risk unreachable in this tool.
* CBC needs the whole ciphertext in memory.  The tool documents this limit;
  hashing, HMAC, signing and container verification stream in 64 KiB chunks.
* Pure-Python AES runs at roughly 0.1–0.5 MB/s, so this is a course tool, not
  a production file encryptor.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from collections.abc import Sequence

from . import mac, modes, rsa
from .sha256 import SHA256

__all__ = [
    "AES_KEY_LEN",
    "CHUNK_SIZE",
    "FileToolError",
    "HEADER_LEN",
    "IV_LEN",
    "MAC_KEY_LEN",
    "MAGIC",
    "MIN_CONTAINER_LEN",
    "TAG_LEN",
    "VERSION",
    "check_key_separation",
    "decrypt_file",
    "encrypt_file",
    "generate_keys",
    "hash_file",
    "hmac_file",
    "load_aes_key",
    "load_hmac_key",
    "load_keys_dir",
    "load_mac_key",
    "load_private_key",
    "load_public_key",
    "main",
    "sign_file",
    "verify_file",
]

MAGIC = b"CSE2"
VERSION = 1
IV_LEN = 16
TAG_LEN = 32
AES_KEY_LEN = 16
MAC_KEY_LEN = 32
HEADER_LEN = len(MAGIC) + 1 + IV_LEN  # 21
MIN_CONTAINER_LEN = HEADER_LEN + 16 + TAG_LEN  # 69
CHUNK_SIZE = 64 * 1024

_PUBLIC_FIELDS = ("n", "e")
_PRIVATE_FIELDS = ("n", "d", "p", "q", "dp", "dq", "qinv")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

_KEY_FILENAMES = ("aes.key", "mac.key", "rsa_private.key", "rsa_public.key")


class FileToolError(Exception):
    """A user-facing file-tool error (printed as ``error: ...``, exit 1)."""


# ---------------------------------------------------------------------------
# Small type and path helpers
# ---------------------------------------------------------------------------


def _require_bytes(value: object, name: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes, bytearray or memoryview")


def _require_input_file(path: object, what: str = "input file") -> str:
    raw = os.fspath(path)
    if not os.path.exists(raw):
        raise FileToolError(f"{what} not found: {raw}")
    if os.path.isdir(raw):
        raise FileToolError(f"{what} is a directory: {raw}")
    if not os.path.isfile(raw):
        raise FileToolError(f"{what} is not a regular file: {raw}")
    return raw


def _require_directory(path: object, what: str = "keys directory") -> str:
    raw = os.fspath(path)
    if not os.path.exists(raw):
        raise FileToolError(f"{what} not found: {raw}")
    if not os.path.isdir(raw):
        raise FileToolError(f"{what} is not a directory: {raw}")
    return raw


def _read_bytes(path: object, what: str = "file") -> bytes:
    raw = _require_input_file(path, what)
    try:
        with open(raw, "rb") as handle:
            return handle.read()
    except PermissionError:
        raise FileToolError(f"permission denied reading {raw}") from None
    except OSError as exc:
        raise FileToolError(f"cannot read {raw}: {exc.strerror or exc}") from None


def _read_text(path: object, what: str = "key file") -> str:
    raw = _require_input_file(path, what)
    data = _read_bytes(raw, what)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise FileToolError(f"{what} is not ASCII text: {raw}") from None


def _same_path(left: object, right: object) -> bool:
    left_raw = os.path.abspath(os.fspath(left))
    right_raw = os.path.abspath(os.fspath(right))
    if os.path.normcase(left_raw) == os.path.normcase(right_raw):
        return True
    try:
        return os.path.samefile(left_raw, right_raw)
    except OSError:
        return False


def _check_output_path(
    output: object, input_path: object | None = None, force: bool = False
) -> str:
    """Validate an output path and return it as a string."""

    raw = os.fspath(output)
    if input_path is not None and _same_path(raw, input_path):
        raise FileToolError("input and output paths must differ")
    if os.path.isdir(raw):
        raise FileToolError(f"output path is a directory: {raw}")
    if os.path.exists(raw):
        if not force:
            raise FileToolError(f"refusing to overwrite {raw} (use --force)")
        if not os.path.isfile(raw):
            raise FileToolError(f"output path is not a regular file: {raw}")
    parent = os.path.dirname(os.path.abspath(raw))
    if not os.path.isdir(parent):
        raise FileToolError(f"output directory does not exist: {parent}")
    return raw


def _fsync_parent_directory(directory: str) -> None:
    """Best-effort fsync of the directory entry after an atomic rename."""

    dir_fd: int | None = None
    try:
        dir_fd = os.open(
            directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        os.fsync(dir_fd)
    except OSError:
        # Data is already fsynced and renamed; this only affects durability after a crash.
        pass
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _atomic_write(path: object, data: bytes, mode: int = 0o644) -> str:
    """Write *data* to *path* atomically (temp file in the same directory).

    The temporary file is created with ``os.open(..., mode)`` so secrets never
    exist momentarily with a permissive mode, then ``os.replace`` renames it
    over the destination.  A failure removes the temporary file.
    """

    raw = os.path.abspath(os.fspath(path))
    directory = os.path.dirname(raw)
    base = os.path.basename(raw)
    if not os.path.isdir(directory):
        raise FileToolError(f"output directory does not exist: {directory}")

    temporary: str | None = None
    descriptor: int | None = None
    try:
        for _ in range(10):
            candidate = os.path.join(
                directory, f".{base}.tmp-{secrets.token_hex(8)}"
            )
            try:
                descriptor = os.open(
                    candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode
                )
            except FileExistsError:
                continue
            temporary = candidate
            break
        if descriptor is None or temporary is None:
            raise FileToolError(
                f"cannot create a temporary file in {directory}"
            )
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, raw)
        temporary = None
    except PermissionError:
        raise FileToolError(f"permission denied writing {raw}") from None
    except OSError as exc:
        raise FileToolError(f"cannot write {raw}: {exc.strerror or exc}") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    _fsync_parent_directory(directory)
    return raw


# ---------------------------------------------------------------------------
# Streaming hash, HMAC and signatures
# ---------------------------------------------------------------------------


def hash_file(path: object) -> bytes:
    """Return the SHA-256 digest of a file, reading it in 64 KiB chunks."""

    raw = _require_input_file(path)
    hasher = SHA256()
    try:
        with open(raw, "rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
    except PermissionError:
        raise FileToolError(f"permission denied reading {raw}") from None
    except OSError as exc:
        raise FileToolError(f"cannot read {raw}: {exc.strerror or exc}") from None
    return hasher.digest()


def hmac_file(path: object, key: bytes) -> bytes:
    """Return HMAC-SHA256 of a file, reading it in 64 KiB chunks."""

    raw = _require_input_file(path)
    key_bytes = _require_bytes(key, "HMAC key")
    if not key_bytes:
        raise FileToolError("HMAC key must not be empty")
    authenticator = mac.HMAC(key_bytes)
    try:
        with open(raw, "rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                authenticator.update(chunk)
    except PermissionError:
        raise FileToolError(f"permission denied reading {raw}") from None
    except OSError as exc:
        raise FileToolError(f"cannot read {raw}: {exc.strerror or exc}") from None
    return authenticator.digest()


def sign_file(path: object, private: rsa.PrivateKey) -> bytes:
    """Hash a file in chunks and return its RSASSA-PKCS1-v1_5 signature."""

    digest = hash_file(path)
    try:
        return rsa.sign_digest(digest, private)
    except (TypeError, ValueError) as exc:
        raise FileToolError(f"signing failed: {exc}") from None


def verify_file(
    path: object, signature_path: object, public: rsa.PublicKey
) -> bool:
    """Verify a signature file over a file's SHA-256 digest."""

    digest = hash_file(path)
    signature = _read_bytes(signature_path, "signature file")
    try:
        return rsa.verify_digest(digest, signature, public)
    except (TypeError, ValueError) as exc:
        raise FileToolError(f"verification failed: {exc}") from None


# ---------------------------------------------------------------------------
# Key files
# ---------------------------------------------------------------------------


def _parse_hex(text: str, name: str) -> bytes:
    value = text.strip()
    if not value or len(value) % 2 != 0 or any(ch not in _HEX_DIGITS for ch in value):
        raise FileToolError(f"invalid hex for {name}")
    return bytes.fromhex(value)


def _parse_int_hex(text: str, name: str) -> int:
    value = text.strip()
    if not value or any(ch not in _HEX_DIGITS for ch in value):
        raise FileToolError(f"invalid hex for {name}")
    number = int(value, 16)
    if number <= 0:
        raise FileToolError(f"{name} must be positive")
    return number


def load_hmac_key(path: object) -> bytes:
    """Load an HMAC key of any non-empty length from a hex file."""

    text = _read_text(path, "key file")
    if not text.strip():
        raise FileToolError(f"key file is empty: {path}")
    key = _parse_hex(text, f"key {path}")
    if not key:
        raise FileToolError(f"key file is empty: {path}")
    return key


def load_mac_key(path: object) -> bytes:
    """Load a container MAC key (exactly 32 bytes) from a hex file."""

    key = load_hmac_key(path)
    if len(key) != MAC_KEY_LEN:
        raise FileToolError(
            f"MAC key must be exactly {MAC_KEY_LEN} bytes, got {len(key)}"
        )
    return key


def load_aes_key(path: object) -> bytes:
    """Load an AES-128 key (exactly 16 bytes) from a hex file."""

    key = load_hmac_key(path)
    if len(key) != AES_KEY_LEN:
        raise FileToolError(
            f"AES key must be exactly {AES_KEY_LEN} bytes, got {len(key)}"
        )
    return key


def _load_named_ints(path: object, fields: tuple[str, ...]) -> dict[str, int]:
    text = _read_text(path, "key file")
    values: dict[str, int] = {}
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise FileToolError(
                f"{path}: line {line_number}: expected 'name = hex'"
            )
        name, _, value = line.partition("=")
        name = name.strip()
        if name not in fields:
            raise FileToolError(f"unknown field {name!r} in {path}")
        if name in values:
            raise FileToolError(f"duplicate field {name!r} in {path}")
        values[name] = _parse_int_hex(value, f"{name} in {path}")
    missing = [name for name in fields if name not in values]
    if missing:
        raise FileToolError(
            f"missing field(s) in {path}: {', '.join(missing)}"
        )
    return values


def load_public_key(path: object) -> rsa.PublicKey:
    """Load a public key from ``n = hex`` / ``e = hex`` lines."""

    values = _load_named_ints(path, _PUBLIC_FIELDS)
    return rsa.PublicKey(values["n"], values["e"])


def load_private_key(path: object) -> rsa.PrivateKey:
    """Load a private key from the seven ``name = hex`` CRT fields."""

    values = _load_named_ints(path, _PRIVATE_FIELDS)
    return rsa.PrivateKey(*(values[name] for name in _PRIVATE_FIELDS))


def load_keys_dir(
    directory: object,
) -> tuple[bytes, bytes, rsa.PrivateKey, rsa.PublicKey]:
    """Load the four files written by :func:`generate_keys`."""

    raw = _require_directory(directory)
    return (
        load_aes_key(os.path.join(raw, "aes.key")),
        load_mac_key(os.path.join(raw, "mac.key")),
        load_private_key(os.path.join(raw, "rsa_private.key")),
        load_public_key(os.path.join(raw, "rsa_public.key")),
    )


def check_key_separation(aes_key: bytes, mac_key: bytes) -> None:
    """Refuse key reuse between AES and HMAC.

    The MAC key must differ from the AES key and must not start with it, so
    an accidental ``mac.key = aes.key + ...`` is caught.
    """

    aes_bytes = _require_bytes(aes_key, "AES key")
    mac_bytes = _require_bytes(mac_key, "MAC key")
    if len(aes_bytes) != AES_KEY_LEN:
        raise FileToolError(
            f"AES key must be exactly {AES_KEY_LEN} bytes, got {len(aes_bytes)}"
        )
    if not mac_bytes:
        raise FileToolError("MAC key must not be empty")
    if aes_bytes == mac_bytes or mac_bytes.startswith(aes_bytes):
        raise FileToolError(
            "AES key and MAC key must be different; "
            "the MAC key must not start with the AES key"
        )


# ---------------------------------------------------------------------------
# Container encryption and decryption
# ---------------------------------------------------------------------------


def _check_container_keys(aes_key: bytes, mac_key: bytes) -> tuple[bytes, bytes]:
    aes_bytes = _require_bytes(aes_key, "AES key")
    mac_bytes = _require_bytes(mac_key, "MAC key")
    if len(aes_bytes) != AES_KEY_LEN:
        raise FileToolError(
            f"AES key must be exactly {AES_KEY_LEN} bytes, got {len(aes_bytes)}"
        )
    if len(mac_bytes) != MAC_KEY_LEN:
        raise FileToolError(
            f"MAC key must be exactly {MAC_KEY_LEN} bytes, got {len(mac_bytes)}"
        )
    check_key_separation(aes_bytes, mac_bytes)
    return aes_bytes, mac_bytes


def encrypt_file(
    input_path: object,
    output_path: object,
    aes_key: bytes,
    mac_key: bytes,
) -> None:
    """Encrypt a file into the CSE2 encrypt-then-MAC container."""

    aes_bytes, mac_bytes = _check_container_keys(aes_key, mac_key)
    raw = _require_input_file(input_path)
    plaintext = _read_bytes(raw)

    iv = secrets.token_bytes(IV_LEN)
    try:
        ciphertext = modes.cbc_encrypt(aes_bytes, iv, plaintext)
    except (TypeError, ValueError) as exc:
        raise FileToolError(f"encryption failed: {exc}") from None

    header = MAGIC + bytes([VERSION]) + iv
    tag = mac.HMAC(mac_bytes)
    tag.update(header)
    tag.update(ciphertext)
    _atomic_write(output_path, header + ciphertext + tag.digest())


def decrypt_file(
    input_path: object,
    output_path: object,
    aes_key: bytes,
    mac_key: bytes,
) -> None:
    """Verify and decrypt a CSE2 container from one immutable in-memory snapshot.

    The complete container is buffered once because CBC and the HMAC must bind
    to exactly the same bytes.  This intentionally requires memory up to the
    container size.
    """

    aes_bytes, mac_bytes = _check_container_keys(aes_key, mac_key)
    raw = _require_input_file(input_path, "container")

    try:
        with open(raw, "rb") as handle:
            stat_result = os.fstat(handle.fileno())
            if stat_result.st_mode & 0o170000 != 0o100000:
                raise FileToolError("container is not a regular file")
            size = stat_result.st_size
            if size < MIN_CONTAINER_LEN:
                raise FileToolError(
                    f"container is too short ({size} bytes; "
                    f"need at least {MIN_CONTAINER_LEN})"
                )

            header = handle.read(HEADER_LEN)
            if len(header) != HEADER_LEN:
                raise FileToolError(
                    f"container is too short ({len(header)} bytes; "
                    f"need at least {MIN_CONTAINER_LEN})"
                )
            if header[: len(MAGIC)] != MAGIC:
                raise FileToolError("not a CSE2 container (bad magic)")
            version = header[len(MAGIC)]
            if version != VERSION:
                raise FileToolError(
                    f"unsupported container version {version} "
                    f"(expected {VERSION})"
                )
            iv = header[len(MAGIC) + 1 :]

            remainder = handle.read(size - HEADER_LEN)
            if len(remainder) != size - HEADER_LEN:
                raise FileToolError("unexpected end of container while reading snapshot")

            snapshot = header + remainder
    except PermissionError:
        raise FileToolError(f"permission denied reading {raw}") from None
    except OSError as exc:
        raise FileToolError(f"cannot read {raw}: {exc.strerror or exc}") from None

    if len(snapshot) != size:
        raise FileToolError("unexpected end of container while reading snapshot")

    ciphertext = snapshot[HEADER_LEN:-TAG_LEN]
    stored_tag = snapshot[-TAG_LEN:]
    if len(stored_tag) != TAG_LEN:
        raise FileToolError("container is missing its authentication tag")

    authenticator = mac.HMAC(mac_bytes)
    authenticator.update(header)
    authenticator.update(ciphertext)
    if not secrets.compare_digest(authenticator.digest(), stored_tag):
        raise FileToolError(
            "authentication failed: wrong MAC key or corrupted container"
        )

    try:
        plaintext = modes.cbc_decrypt(aes_bytes, iv, ciphertext)
    except (TypeError, ValueError) as exc:
        raise FileToolError(
            f"decryption failed (wrong AES key or corrupted container): {exc}"
        ) from None

    _atomic_write(output_path, plaintext, 0o600)


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------


def generate_keys(
    directory: object, bits: int = 2048, force: bool = False
) -> None:
    """Generate an RSA pair plus random AES and MAC keys into *directory*."""

    raw = os.fspath(directory)
    try:
        os.makedirs(raw, exist_ok=True)
    except OSError as exc:
        raise FileToolError(
            f"cannot create keys directory {raw}: {exc.strerror or exc}"
        ) from None
    if not os.path.isdir(raw):
        raise FileToolError(f"keys path is not a directory: {raw}")

    paths = {
        name: os.path.join(raw, name) for name in _KEY_FILENAMES
    }
    if not force:
        existing = [path for path in paths.values() if os.path.exists(path)]
        if existing:
            raise FileToolError(
                "refusing to overwrite existing key file(s): "
                + ", ".join(existing)
                + " (use --force)"
            )

    try:
        public, private = rsa.generate_keypair(bits=bits)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise FileToolError(f"key generation failed: {exc}") from None

    while True:
        aes_key = secrets.token_bytes(AES_KEY_LEN)
        mac_key = secrets.token_bytes(MAC_KEY_LEN)
        if aes_key != mac_key and not mac_key.startswith(aes_key):
            break

    private_values = (
        private.n,
        private.d,
        private.p,
        private.q,
        private.dp,
        private.dq,
        private.qinv,
    )
    private_text = "".join(
        f"{name} = {value:x}\n"
        for name, value in zip(_PRIVATE_FIELDS, private_values)
    )
    public_text = "".join(
        f"{name} = {value:x}\n"
        for name, value in zip(_PUBLIC_FIELDS, (public.n, public.e))
    )

    _atomic_write(paths["aes.key"], aes_key.hex().encode("ascii") + b"\n", 0o600)
    _atomic_write(paths["mac.key"], mac_key.hex().encode("ascii") + b"\n", 0o600)
    _atomic_write(
        paths["rsa_private.key"], private_text.encode("ascii"), 0o600
    )
    _atomic_write(
        paths["rsa_public.key"], public_text.encode("ascii"), 0o644
    )


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------


def _resolve_container_keys(
    args: argparse.Namespace,
) -> tuple[bytes, bytes]:
    if args.keys_dir is not None:
        aes_key, mac_key, _, _ = load_keys_dir(args.keys_dir)
        return aes_key, mac_key
    return load_aes_key(args.key), load_mac_key(args.mackey)


def _default_decrypt_output(path: object) -> str:
    raw = os.fspath(path)
    base = raw[:-4] if raw.endswith(".enc") else raw
    return base + ".dec"


def _cmd_keygen(args: argparse.Namespace) -> int:
    generate_keys(args.out, bits=args.bits, force=args.force)
    print(f"keys written to {args.out}")
    print(f"  aes.key          AES-128 key (16 bytes, mode 0600)")
    print(f"  mac.key          HMAC key (32 bytes, mode 0600)")
    print(f"  rsa_private.key  RSA private key ({args.bits}-bit, mode 0600)")
    print(f"  rsa_public.key   RSA public key ({args.bits}-bit)")
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    aes_key, mac_key = _resolve_container_keys(args)
    output = args.output or (os.fspath(args.file) + ".enc")
    output = _check_output_path(output, args.file, args.force)
    encrypt_file(args.file, output, aes_key, mac_key)
    print(f"encrypted {args.file} -> {output} ({os.path.getsize(output)} bytes)")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    aes_key, mac_key = _resolve_container_keys(args)
    output = args.output or _default_decrypt_output(args.file)
    output = _check_output_path(output, args.file, args.force)
    decrypt_file(args.file, output, aes_key, mac_key)
    print(f"decrypted {args.file} -> {output} ({os.path.getsize(output)} bytes)")
    return 0


def _cmd_hmac(args: argparse.Namespace) -> int:
    key = load_hmac_key(args.mackey)
    print(hmac_file(args.file, key).hex())
    return 0


def _cmd_hash(args: argparse.Namespace) -> int:
    print(hash_file(args.file).hex())
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    private = load_private_key(args.priv)
    output = args.output or (os.fspath(args.file) + ".sig")
    output = _check_output_path(output, args.file, args.force)
    signature = sign_file(args.file, private)
    _atomic_write(output, signature)
    print(f"signature written to {output} ({len(signature)} bytes)")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    public = load_public_key(args.pub)
    valid = verify_file(args.file, args.signature, public)
    print("VALID" if valid else "INVALID")
    return 0 if valid else 1


def _cmd_all(args: argparse.Namespace) -> int:
    raw = _require_input_file(args.file)
    aes_key, mac_key, private, public = load_keys_dir(args.keys_dir)
    check_key_separation(aes_key, mac_key)

    container = raw + ".enc"
    signature_path = raw + ".sig"
    _check_output_path(container, raw, args.force)
    _check_output_path(signature_path, raw, args.force)

    size = os.path.getsize(raw)
    digest = hash_file(raw)
    tag = hmac_file(raw, mac_key)

    encrypt_file(raw, container, aes_key, mac_key)
    signature = sign_file(raw, private)
    _atomic_write(signature_path, signature)
    valid = verify_file(raw, signature_path, public)

    print(f"file:            {raw}")
    print(f"size:            {size} bytes")
    print(f"sha256:          {digest.hex()}")
    print(f"hmac-sha256:     {tag.hex()}")
    print(f"encrypted:       {container} ({os.path.getsize(container)} bytes)")
    print(
        f"signature:       {signature_path} "
        f"({os.path.getsize(signature_path)} bytes)"
    )
    print(f"signature check: {'VALID' if valid else 'INVALID'}")
    return 0 if valid else 1


# ---------------------------------------------------------------------------
# Argument parsing and entry point
# ---------------------------------------------------------------------------


def _add_key_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--key", metavar="FILE", help="AES key file (hex)")
    parser.add_argument("--mackey", metavar="FILE", help="MAC key file (hex)")
    parser.add_argument(
        "--keys",
        dest="keys_dir",
        metavar="DIR",
        help="keys directory written by keygen",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m cse242crypto",
        description=(
            "Encrypt, decrypt, hash, MAC and sign files with the "
            "cse242crypto library."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", metavar="command")

    keygen = subcommands.add_parser("keygen", help="generate RSA, AES and MAC keys")
    keygen.add_argument("--out", required=True, metavar="DIR")
    keygen.add_argument("--bits", type=int, default=2048, metavar="N")
    keygen.add_argument("--force", action="store_true")
    keygen.set_defaults(handler=_cmd_keygen)

    encrypt = subcommands.add_parser("encrypt", help="encrypt a file")
    encrypt.add_argument("file", metavar="FILE")
    _add_key_options(encrypt)
    encrypt.add_argument("-o", "--out", dest="output", metavar="OUT")
    encrypt.add_argument("--force", action="store_true")
    encrypt.set_defaults(handler=_cmd_encrypt)

    decrypt = subcommands.add_parser("decrypt", help="verify and decrypt a file")
    decrypt.add_argument("file", metavar="FILE")
    _add_key_options(decrypt)
    decrypt.add_argument("-o", "--out", dest="output", metavar="OUT")
    decrypt.add_argument("--force", action="store_true")
    decrypt.set_defaults(handler=_cmd_decrypt)

    hmac_parser = subcommands.add_parser("hmac", help="print a file's HMAC-SHA256")
    hmac_parser.add_argument("file", metavar="FILE")
    hmac_parser.add_argument("--mackey", required=True, metavar="FILE")
    hmac_parser.set_defaults(handler=_cmd_hmac)

    hash_parser = subcommands.add_parser("hash", help="print a file's SHA-256")
    hash_parser.add_argument("file", metavar="FILE")
    hash_parser.set_defaults(handler=_cmd_hash)

    sign = subcommands.add_parser("sign", help="sign a file's SHA-256 digest")
    sign.add_argument("file", metavar="FILE")
    sign.add_argument("--priv", required=True, metavar="FILE")
    sign.add_argument("-o", "--out", dest="output", metavar="SIG")
    sign.add_argument("--force", action="store_true")
    sign.set_defaults(handler=_cmd_sign)

    verify = subcommands.add_parser("verify", help="verify a file signature")
    verify.add_argument("file", metavar="FILE")
    verify.add_argument("signature", metavar="SIG")
    verify.add_argument("--pub", required=True, metavar="FILE")
    verify.set_defaults(handler=_cmd_verify)

    all_parser = subcommands.add_parser(
        "all", help="hash, MAC, encrypt and sign in one run"
    )
    all_parser.add_argument("file", metavar="FILE")
    all_parser.add_argument("--keys", dest="keys_dir", required=True, metavar="DIR")
    all_parser.add_argument("--force", action="store_true")
    all_parser.set_defaults(handler=_cmd_all)

    return parser


def _validate_key_options(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> None:
    if args.command not in {"encrypt", "decrypt"}:
        return
    if args.keys_dir is not None:
        if args.key is not None or args.mackey is not None:
            parser.error("use either --keys DIR or --key/--mackey, not both")
    elif args.key is None or args.mackey is None:
        parser.error("either --keys DIR or both --key and --mackey are required")


def _interactive(parser: argparse.ArgumentParser) -> int:
    try:
        target = input("File name to protect: ").strip()
    except EOFError:
        raise FileToolError("no file name provided") from None
    if not target:
        raise FileToolError("no file name provided")

    keys_dir = "keys"
    if not os.path.isdir(keys_dir):
        print(
            f"Keys directory './{keys_dir}' does not exist.",
            file=sys.stderr,
        )
        try:
            answer = input(
                f"Generate a new key set in './{keys_dir}' now? [y/N]: "
            ).strip().lower()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            raise FileToolError(f"keys directory '{keys_dir}' is required")
        generate_keys(keys_dir, bits=2048)
        print(f"generated a new key set in ./{keys_dir}")

    args = parser.parse_args(["all", target, "--keys", keys_dir])
    return args.handler(args)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the file tool and return a process exit code."""

    parser = build_parser()
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        if not arguments:
            return _interactive(parser)
        args = parser.parse_args(arguments)
        _validate_key_options(parser, args)
        handler = getattr(args, "handler", None)
        if handler is None:
            parser.error("a command is required")
        return handler(args)
    except FileToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
