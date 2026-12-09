"""File tool (P6) — API stub.

This stub exists only so the P6 tests can be written and run before the
implementation.  Every operation raises ``NotImplementedError``; the container
constants are real so the tests can describe the expected layout.
"""

from __future__ import annotations

from collections.abc import Sequence

from . import rsa

MAGIC = b"CSE2"
VERSION = 1
IV_LEN = 16
TAG_LEN = 32
AES_KEY_LEN = 16
MAC_KEY_LEN = 32
HEADER_LEN = len(MAGIC) + 1 + IV_LEN
MIN_CONTAINER_LEN = HEADER_LEN + 16 + TAG_LEN
CHUNK_SIZE = 64 * 1024


class FileToolError(Exception):
    """A user-facing file-tool error."""


def main(argv: Sequence[str] | None = None) -> int:
    raise NotImplementedError("main is not implemented yet (P6 stub)")


def generate_keys(directory: object, bits: int = 2048, force: bool = False) -> None:
    raise NotImplementedError("generate_keys is not implemented yet (P6 stub)")


def load_hmac_key(path: object) -> bytes:
    raise NotImplementedError("load_hmac_key is not implemented yet (P6 stub)")


def load_mac_key(path: object) -> bytes:
    raise NotImplementedError("load_mac_key is not implemented yet (P6 stub)")


def load_aes_key(path: object) -> bytes:
    raise NotImplementedError("load_aes_key is not implemented yet (P6 stub)")


def load_public_key(path: object) -> rsa.PublicKey:
    raise NotImplementedError("load_public_key is not implemented yet (P6 stub)")


def load_private_key(path: object) -> rsa.PrivateKey:
    raise NotImplementedError("load_private_key is not implemented yet (P6 stub)")


def load_keys_dir(
    directory: object,
) -> tuple[bytes, bytes, rsa.PrivateKey, rsa.PublicKey]:
    raise NotImplementedError("load_keys_dir is not implemented yet (P6 stub)")


def check_key_separation(aes_key: bytes, mac_key: bytes) -> None:
    raise NotImplementedError("check_key_separation is not implemented yet (P6 stub)")


def hash_file(path: object) -> bytes:
    raise NotImplementedError("hash_file is not implemented yet (P6 stub)")


def hmac_file(path: object, key: bytes) -> bytes:
    raise NotImplementedError("hmac_file is not implemented yet (P6 stub)")


def sign_file(path: object, private: rsa.PrivateKey) -> bytes:
    raise NotImplementedError("sign_file is not implemented yet (P6 stub)")


def verify_file(
    path: object, signature_path: object, public: rsa.PublicKey
) -> bool:
    raise NotImplementedError("verify_file is not implemented yet (P6 stub)")


def encrypt_file(
    input_path: object,
    output_path: object,
    aes_key: bytes,
    mac_key: bytes,
) -> None:
    raise NotImplementedError("encrypt_file is not implemented yet (P6 stub)")


def decrypt_file(
    input_path: object,
    output_path: object,
    aes_key: bytes,
    mac_key: bytes,
) -> None:
    raise NotImplementedError("decrypt_file is not implemented yet (P6 stub)")
