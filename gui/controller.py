"""Non-UI logic for the optional desktop GUI.

This module contains everything the tkinter layer needs and nothing that needs
a display:

* :func:`build_keygen`, :func:`build_encrypt`, :func:`build_decrypt`,
  :func:`build_hash`, :func:`build_hmac`, :func:`build_sign`,
  :func:`build_verify` and :func:`build_all` turn form values into the exact
  argument list that ``python -m cse242crypto`` accepts;
* :func:`run` calls the package entry point in-process and captures its
  stdout, stderr and exit code;
* :func:`run_async` runs :func:`run` in a daemon thread so the window never
  freezes;
* :func:`describe` renders a result as plain text for the output pane.

The controller never implements cryptography and never touches key bytes: it
only passes file paths to ``cse242crypto.filetool`` through the public entry
point.  Consequently nothing here can display a secret key.
"""

from __future__ import annotations

import contextlib
import io
import os
import shlex
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from cse242crypto.__main__ import main as cli_main

__all__ = [
    "CommandResult",
    "build_all",
    "build_decrypt",
    "build_encrypt",
    "build_hash",
    "build_hmac",
    "build_keygen",
    "build_sign",
    "build_verify",
    "describe",
    "run",
    "run_async",
    "split_command_line",
]

DEFAULT_RSA_BITS = 2048


@dataclass(frozen=True)
class CommandResult:
    """Outcome of one CLI invocation."""

    argv: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        """True when the command exited with code 0."""

        return self.exit_code == 0


# ---------------------------------------------------------------------------
# Small validation helpers
# ---------------------------------------------------------------------------


def _required_path(value: object, what: str) -> str:
    """Return a non-empty path string or raise ``ValueError``."""

    if value is None:
        raise ValueError(f"{what} is required")
    raw = os.fspath(value)  # type: ignore[arg-type]
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    text = raw.strip()
    if not text:
        raise ValueError(f"{what} is required")
    return text


def _optional_path(value: object) -> str | None:
    """Return a stripped path, or ``None`` for an empty form field."""

    if value is None:
        return None
    raw = os.fspath(value)  # type: ignore[arg-type]
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    text = raw.strip()
    return text or None


def _append_output(argv: list[str], output: object) -> None:
    text = _optional_path(output)
    if text is not None:
        argv.extend(["-o", text])


def _append_force(argv: list[str], force: bool) -> None:
    if force:
        argv.append("--force")


def _container_keys(
    argv: list[str],
    keys_dir: object,
    key: object,
    mackey: object,
) -> None:
    """Append exactly one accepted key style for encrypt/decrypt."""

    directory = _optional_path(keys_dir)
    aes_key = _optional_path(key)
    mac_key = _optional_path(mackey)

    if directory is not None and (aes_key is not None or mac_key is not None):
        raise ValueError("use either a keys directory or both key files, not both")
    if directory is not None:
        argv.extend(["--keys", directory])
        return
    if aes_key is None or mac_key is None:
        raise ValueError(
            "provide either a keys directory or both the AES key and the MAC key"
        )
    argv.extend(["--key", aes_key, "--mackey", mac_key])


# ---------------------------------------------------------------------------
# Argument builders (one per CLI subcommand)
# ---------------------------------------------------------------------------


def build_keygen(
    out: object,
    bits: object = DEFAULT_RSA_BITS,
    force: bool = False,
) -> list[str]:
    """Build ``keygen --out DIR [--bits N] [--force]``."""

    argv = ["keygen", "--out", _required_path(out, "output directory")]
    try:
        size = int(bits)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError("RSA size must be an integer") from None
    if size <= 0:
        raise ValueError("RSA size must be positive")
    if size != DEFAULT_RSA_BITS:
        argv.extend(["--bits", str(size)])
    _append_force(argv, force)
    return argv


def build_encrypt(
    file: object,
    *,
    keys_dir: object = None,
    key: object = None,
    mackey: object = None,
    output: object = None,
    force: bool = False,
) -> list[str]:
    """Build ``encrypt FILE (--keys DIR | --key F --mackey F) [-o OUT]``."""

    argv = ["encrypt", _required_path(file, "input file")]
    _container_keys(argv, keys_dir, key, mackey)
    _append_output(argv, output)
    _append_force(argv, force)
    return argv


def build_decrypt(
    file: object,
    *,
    keys_dir: object = None,
    key: object = None,
    mackey: object = None,
    output: object = None,
    force: bool = False,
) -> list[str]:
    """Build ``decrypt FILE (--keys DIR | --key F --mackey F) [-o OUT]``."""

    argv = ["decrypt", _required_path(file, "container file")]
    _container_keys(argv, keys_dir, key, mackey)
    _append_output(argv, output)
    _append_force(argv, force)
    return argv


def build_hash(file: object) -> list[str]:
    """Build ``hash FILE``."""

    return ["hash", _required_path(file, "input file")]


def build_hmac(file: object, *, mackey: object = None) -> list[str]:
    """Build ``hmac FILE --mackey FILE``."""

    argv = ["hmac", _required_path(file, "input file")]
    mac_key = _optional_path(mackey)
    if mac_key is None:
        raise ValueError("a MAC key file is required")
    argv.extend(["--mackey", mac_key])
    return argv


def build_sign(
    file: object,
    *,
    priv: object = None,
    output: object = None,
    force: bool = False,
) -> list[str]:
    """Build ``sign FILE --priv FILE [-o SIG] [--force]``."""

    argv = ["sign", _required_path(file, "input file")]
    private = _optional_path(priv)
    if private is None:
        raise ValueError("a private key file is required")
    argv.extend(["--priv", private])
    _append_output(argv, output)
    _append_force(argv, force)
    return argv


def build_verify(
    file: object,
    *,
    signature: object = None,
    pub: object = None,
) -> list[str]:
    """Build ``verify FILE SIG --pub FILE``."""

    argv = ["verify", _required_path(file, "input file")]
    signature_path = _optional_path(signature)
    if signature_path is None:
        raise ValueError("a signature file is required")
    argv.append(signature_path)
    public = _optional_path(pub)
    if public is None:
        raise ValueError("a public key file is required")
    argv.extend(["--pub", public])
    return argv


def build_all(
    file: object,
    *,
    keys_dir: object = None,
    force: bool = False,
) -> list[str]:
    """Build ``all FILE --keys DIR [--force]``."""

    argv = ["all", _required_path(file, "input file")]
    directory = _optional_path(keys_dir)
    if directory is None:
        raise ValueError("a keys directory is required")
    argv.extend(["--keys", directory])
    _append_force(argv, force)
    return argv


# ---------------------------------------------------------------------------
# Command-line tab
# ---------------------------------------------------------------------------


def split_command_line(text: str) -> list[str]:
    """Split a typed command line the way a POSIX shell would.

    Quotes are honoured, so paths with spaces work.  An empty line is an error
    rather than a silent no-op, and an unterminated quote is reported as such.
    """

    if not isinstance(text, str):
        raise ValueError("command line must be text")
    try:
        arguments = shlex.split(text)
    except ValueError as exc:
        # shlex says "No closing quotation"; say "quote" because that is the
        # word a user recognises, and keep shlex's own text for detail.
        raise ValueError(
            f"invalid command line (check the quotes): {exc}"
        ) from None
    if not arguments:
        raise ValueError("enter a command first")
    return arguments


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


def run(argv: Sequence[str]) -> CommandResult:
    """Run one CLI argument list in-process and capture its output.

    The return value is a :class:`CommandResult`; user errors come back as a
    non-zero exit code with the library's ``error: ...`` text, never as a
    traceback.  ``argparse`` usage errors are turned into exit code 2, exactly
    as in the command-line tool.
    """

    arguments = [os.fspath(item) for item in argv]
    stdout = io.StringIO()
    stderr = io.StringIO()
    exit_code = 0

    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            exit_code = int(cli_main(list(arguments)))
        except SystemExit as exc:  # argparse calls sys.exit on usage errors
            code = exc.code
            if code is None:
                exit_code = 0
            elif isinstance(code, int):
                exit_code = code
            else:
                print(f"error: {code}", file=sys.stderr)
                exit_code = 1
        except Exception as exc:  # defensive: never leak a traceback
            print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
            exit_code = 1

    return CommandResult(
        argv=tuple(arguments),
        exit_code=exit_code,
        stdout=stdout.getvalue(),
        stderr=stderr.getvalue(),
    )


def run_async(
    argv: Sequence[str],
    callback: Callable[[CommandResult], None],
) -> threading.Thread:
    """Run :func:`run` in a daemon thread and call ``callback`` with the result.

    The caller (the tkinter main loop) must marshal the callback back onto the
    UI thread, for example with ``widget.after(0, ...)``.
    """

    arguments = list(argv)

    def worker() -> None:
        callback(run(arguments))

    thread = threading.Thread(
        target=worker, name="cse242crypto-gui-worker", daemon=True
    )
    thread.start()
    return thread


def describe(result: CommandResult) -> str:
    """Render a result as plain text for the output pane."""

    command = " ".join(shlex.quote(argument) for argument in result.argv)
    lines = [
        f"$ python -m cse242crypto {command}".rstrip(),
        f"exit code: {result.exit_code}",
        "",
    ]
    if result.stdout:
        lines.append(result.stdout.rstrip("\n"))
    if result.stderr:
        if result.stdout:
            lines.append("")
        lines.append(result.stderr.rstrip("\n"))
    return "\n".join(lines)
