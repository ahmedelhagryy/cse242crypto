"""Tests for the GUI controller (non-UI logic).

The controller only builds command lines for ``cse242crypto.filetool.main`` and
runs them while capturing stdout/stderr and the exit code.  These tests never
touch tkinter, so they run on a headless machine.

Written before the implementation (G1): the module under test does not exist in
this commit by design.
"""

from __future__ import annotations

import ast
import sys
import threading
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cse242crypto import filetool  # noqa: E402
from gui import controller  # noqa: E402


# ---------------------------------------------------------------------------
# Argument building
# ---------------------------------------------------------------------------


def test_build_keygen_defaults() -> None:
    assert controller.build_keygen("keys-out") == ["keygen", "--out", "keys-out"]


def test_build_keygen_bits_and_force() -> None:
    assert controller.build_keygen("k", bits=1024, force=True) == [
        "keygen",
        "--out",
        "k",
        "--bits",
        "1024",
        "--force",
    ]


def test_build_encrypt_with_keys_dir() -> None:
    assert controller.build_encrypt("a.txt", keys_dir="keys") == [
        "encrypt",
        "a.txt",
        "--keys",
        "keys",
    ]


def test_build_encrypt_with_key_pair_and_output() -> None:
    assert controller.build_encrypt(
        "a.txt", key="aes.key", mackey="mac.key", output="a.enc", force=True
    ) == [
        "encrypt",
        "a.txt",
        "--key",
        "aes.key",
        "--mackey",
        "mac.key",
        "-o",
        "a.enc",
        "--force",
    ]


def test_build_encrypt_rejects_both_key_styles() -> None:
    with pytest.raises(ValueError, match="either"):
        controller.build_encrypt(
            "a.txt", keys_dir="keys", key="aes.key", mackey="mac.key"
        )


@pytest.mark.parametrize(
    "kwargs",
    [{}, {"key": "aes.key"}, {"mackey": "mac.key"}],
)
def test_build_encrypt_requires_complete_keys(kwargs: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="key"):
        controller.build_encrypt("a.txt", **kwargs)


def test_build_decrypt_mirrors_encrypt() -> None:
    assert controller.build_decrypt("a.enc", keys_dir="keys") == [
        "decrypt",
        "a.enc",
        "--keys",
        "keys",
    ]
    with pytest.raises(ValueError):
        controller.build_decrypt("a.enc")


def test_build_hash() -> None:
    assert controller.build_hash("a.txt") == ["hash", "a.txt"]


def test_build_hmac_requires_key() -> None:
    assert controller.build_hmac("a.txt", mackey="mac.key") == [
        "hmac",
        "a.txt",
        "--mackey",
        "mac.key",
    ]
    with pytest.raises(ValueError, match="MAC key"):
        controller.build_hmac("a.txt", mackey="  ")


def test_build_sign() -> None:
    assert controller.build_sign("a.txt", priv="rsa_private.key") == [
        "sign",
        "a.txt",
        "--priv",
        "rsa_private.key",
    ]
    assert controller.build_sign(
        "a.txt", priv="p.key", output="a.sig", force=True
    ) == ["sign", "a.txt", "--priv", "p.key", "-o", "a.sig", "--force"]


def test_build_verify() -> None:
    assert controller.build_verify("a.txt", signature="a.sig", pub="rsa_public.key") == [
        "verify",
        "a.txt",
        "a.sig",
        "--pub",
        "rsa_public.key",
    ]
    with pytest.raises(ValueError, match="signature"):
        controller.build_verify("a.txt", signature="", pub="p.key")


def test_build_all() -> None:
    assert controller.build_all("a.txt", keys_dir="keys") == [
        "all",
        "a.txt",
        "--keys",
        "keys",
    ]
    with pytest.raises(ValueError, match="keys"):
        controller.build_all("a.txt", keys_dir="")


@pytest.mark.parametrize(
    "builder",
    [
        lambda: controller.build_encrypt("", keys_dir="k"),
        lambda: controller.build_hash("   "),
        lambda: controller.build_sign("a", priv=""),
        lambda: controller.build_verify("a", signature="s", pub=""),
        lambda: controller.build_keygen(""),
    ],
)
def test_builders_reject_empty_paths(builder) -> None:
    with pytest.raises(ValueError):
        builder()


def test_force_defaults_to_false() -> None:
    assert "--force" not in controller.build_encrypt("a", keys_dir="k")
    assert "--force" not in controller.build_decrypt("a", keys_dir="k")
    assert "--force" not in controller.build_sign("a", priv="p")
    assert "--force" not in controller.build_all("a", keys_dir="k")


# ---------------------------------------------------------------------------
# Command-line splitting for the CLI tab
# ---------------------------------------------------------------------------


def test_split_command_line() -> None:
    assert controller.split_command_line("  hash  'my file.txt' ") == [
        "hash",
        "my file.txt",
    ]


def test_split_command_line_rejects_unbalanced_quotes() -> None:
    with pytest.raises(ValueError, match="quote"):
        controller.split_command_line("hash 'unterminated")


def test_split_command_line_rejects_empty() -> None:
    with pytest.raises(ValueError):
        controller.split_command_line("   ")


# ---------------------------------------------------------------------------
# Running commands
# ---------------------------------------------------------------------------


def test_run_hash_success(tmp_path: Path) -> None:
    target = tmp_path / "data.bin"
    target.write_bytes(b"gui controller")
    result = controller.run(controller.build_hash(str(target)))
    assert result.exit_code == 0
    assert result.stdout.strip() == filetool.hash_file(target).hex()
    assert result.stderr == ""
    assert result.ok is True


def test_run_missing_file_returns_clean_error(tmp_path: Path) -> None:
    missing = tmp_path / "nope.bin"
    result = controller.run(controller.build_hash(str(missing)))
    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr.startswith("error: ")
    assert "Traceback" not in result.stderr


def test_run_usage_error_is_captured_as_exit_code_two() -> None:
    result = controller.run(["hash"])
    assert result.exit_code == 2
    assert "usage:" in result.stderr


def test_run_verify_reports_invalid_with_exit_code_one(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    assert controller.run(controller.build_keygen(str(keys), bits=512)).exit_code == 0
    target = tmp_path / "msg.txt"
    target.write_bytes(b"sign me")
    signed = controller.run(
        controller.build_sign(str(target), priv=str(keys / "rsa_private.key"))
    )
    assert signed.exit_code == 0

    good = controller.run(
        controller.build_verify(
            str(target),
            signature=str(target) + ".sig",
            pub=str(keys / "rsa_public.key"),
        )
    )
    assert good.exit_code == 0
    assert good.stdout.strip() == "VALID"

    target.write_bytes(b"tampered")
    bad = controller.run(
        controller.build_verify(
            str(target),
            signature=str(target) + ".sig",
            pub=str(keys / "rsa_public.key"),
        )
    )
    assert bad.exit_code == 1
    assert bad.stdout.strip() == "INVALID"


def test_keygen_output_never_contains_secret_key_bytes(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    result = controller.run(controller.build_keygen(str(keys), bits=512))
    assert result.exit_code == 0
    output = result.stdout
    assert "aes.key" in output and "mac.key" in output
    for name in ("aes.key", "mac.key", "rsa_private.key"):
        secret_text = (keys / name).read_text(encoding="ascii").strip()
        assert secret_text not in output


def test_round_trip_encrypt_decrypt(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    assert controller.run(controller.build_keygen(str(keys), bits=512)).exit_code == 0
    source = tmp_path / "plain.bin"
    payload = bytes(range(256)) * 3
    source.write_bytes(payload)
    container = tmp_path / "plain.enc"

    encrypted = controller.run(
        controller.build_encrypt(
            str(source), keys_dir=str(keys), output=str(container)
        )
    )
    assert encrypted.exit_code == 0, encrypted.stderr

    restored = tmp_path / "plain.dec"
    decrypted = controller.run(
        controller.build_decrypt(
            str(container), keys_dir=str(keys), output=str(restored)
        )
    )
    assert decrypted.exit_code == 0, decrypted.stderr
    assert restored.read_bytes() == payload


def test_second_encrypt_without_force_fails_and_with_force_succeeds(
    tmp_path: Path,
) -> None:
    keys = tmp_path / "keys"
    assert controller.run(controller.build_keygen(str(keys), bits=512)).exit_code == 0
    source = tmp_path / "plain.bin"
    source.write_bytes(b"x" * 32)
    output = tmp_path / "plain.enc"

    first = controller.run(
        controller.build_encrypt(str(source), keys_dir=str(keys), output=str(output))
    )
    assert first.exit_code == 0
    second = controller.run(
        controller.build_encrypt(str(source), keys_dir=str(keys), output=str(output))
    )
    assert second.exit_code == 1
    # G2: the first version of this assertion looked for "exists", which is not
    # the wording the library uses.  The library is right and is not modified;
    # this new test was corrected to match its actual, clearer message.
    assert "refusing to overwrite" in second.stderr
    assert second.stderr.startswith("error: ")
    forced = controller.run(
        controller.build_encrypt(
            str(source), keys_dir=str(keys), output=str(output), force=True
        )
    )
    assert forced.exit_code == 0


# ---------------------------------------------------------------------------
# Display helpers and threading
# ---------------------------------------------------------------------------


def test_describe_renders_command_exit_code_and_streams() -> None:
    result = controller.CommandResult(
        argv=("hash", "a b.txt"), exit_code=1, stdout="out\n", stderr="error: bad\n"
    )
    text = controller.describe(result)
    assert text.startswith("$ python -m cse242crypto hash 'a b.txt'")
    assert "exit code: 1" in text
    assert "out" in text
    assert "error: bad" in text


def test_describe_for_invalid_signature_is_plain_text() -> None:
    result = controller.CommandResult(
        argv=("verify", "a", "a.sig", "--pub", "p"),
        exit_code=1,
        stdout="INVALID\n",
        stderr="",
    )
    assert "INVALID" in controller.describe(result)


def test_run_async_invokes_callback_and_joins() -> None:
    target = Path(__file__).resolve()
    results: list[controller.CommandResult] = []
    done = threading.Event()

    def callback(result: controller.CommandResult) -> None:
        results.append(result)
        done.set()

    thread = controller.run_async(controller.build_hash(str(target)), callback)
    assert done.wait(30), "worker thread did not finish"
    thread.join(5)
    assert len(results) == 1
    assert results[0].exit_code == 0


def test_run_async_returns_daemon_thread() -> None:
    thread = controller.run_async(
        controller.build_hash(str(Path(__file__).resolve())), lambda result: None
    )
    thread.join(30)
    assert thread.daemon is True


# ---------------------------------------------------------------------------
# Rule checks for the gui package
# ---------------------------------------------------------------------------


GUI_FILES = sorted((REPO_ROOT / "gui").glob("*.py")) if (REPO_ROOT / "gui").exists() else []


def test_gui_package_has_no_forbidden_imports() -> None:
    forbidden = {"hashlib", "hmac", "cryptography", "Crypto", "random", "math",
                 "sympy", "gmpy2"}
    for path in GUI_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden, path
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden, path
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "pow", path


def test_controller_module_does_not_import_tkinter() -> None:
    tree = ast.parse(
        (REPO_ROOT / "gui" / "controller.py").read_text(encoding="utf-8")
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] != "tkinter"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] != "tkinter"
