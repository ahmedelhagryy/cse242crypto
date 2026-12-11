"""End-to-end smoke tests for the GUI (G5): real widgets, real controller.

`tests/test_gui_ui.py` stubs the runner to keep each test instant and precise.
This file does the opposite: it drives the real tkinter window through the real
`gui.controller` -> `cse242crypto.__main__` path, so keygen, encryption,
signing and the CLI tab are exercised exactly as a user would.

Display policy (same as the UI tests): run directly when Tk works; otherwise
re-run this file under `xvfb-run`; skip with a clear reason only when
`xvfb-run` is not installed.
"""

from __future__ import annotations

import gc
import hashlib
import hmac
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

# Collection must not fail on a runner without python3-tk.
try:
    tkinter = pytest.importorskip(
        "tkinter",
        reason=(
            "tkinter is missing (install the system package python3-tk); "
            "skipping the GUI tests"
        ),
    )
except ImportError:  # pytest >= 9.1 only skips ModuleNotFoundError by default
    pytest.skip(
        "tkinter is missing or cannot be loaded (install the system package "
        "python3-tk); skipping the GUI tests",
        allow_module_level=True,
    )

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _display_works() -> bool:
    try:
        root = tkinter.Tk()
    except Exception:
        return False
    root.withdraw()
    root.destroy()
    return True


_DISPLAY_OK = _display_works()
_XVFB_CHILD = os.environ.get("CSE242_GUI_SMOKE_XVFB_CHILD") == "1"

if not _DISPLAY_OK and not _XVFB_CHILD:
    if shutil.which("xvfb-run") is None:
        pytest.skip(
            "no usable Tk display and xvfb-run is not installed; install the "
            "'xvfb' system package (Debian/Ubuntu) to run the GUI smoke tests",
            allow_module_level=True,
        )

    def test_smoke_suite_runs_under_xvfb() -> None:
        env = dict(os.environ)
        env["CSE242_GUI_SMOKE_XVFB_CHILD"] = "1"
        completed = subprocess.run(
            [
                "xvfb-run",
                "-a",
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                str(Path(__file__).resolve()),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=900,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr

else:
    from gui import app as gui_app  # noqa: E402

    _CREATED: list = []

    @pytest.fixture()
    def gui():
        """Return (root, application) with a withdrawn window."""

        root = tkinter.Tk()
        root.withdraw()
        application = gui_app.App(root)
        application.pack(fill="both", expand=True)
        _CREATED.append(application)
        root.update_idletasks()
        try:
            yield root, application
        finally:
            for created in _CREATED:
                created.destroy()
            _CREATED.clear()
            gc.collect()
            root.destroy()

    def wait(app, root, timeout: float = 120.0) -> None:
        deadline = time.monotonic() + timeout
        while app._busy and time.monotonic() < deadline:
            app._drain()
            root.update()
            time.sleep(0.005)
        app._drain()
        root.update()
        assert not app._busy, "the worker never finished"

    def run(app, root, button: str) -> str:
        app.buttons[button].invoke()
        wait(app, root)
        return app.output_text()

    @pytest.fixture()
    def keys(gui, tmp_path: Path) -> Path:
        _, app = gui
        directory = tmp_path / "keys"
        app.fields["keygen_out"].set(str(directory))
        app.fields["keygen_bits"].set("512")
        output = run(app, gui[0], "keygen")
        assert "exit code: 0" in output
        return directory

    # ------------------------------------------------------------------

    def test_keygen_sets_private_modes_and_shows_no_secret(gui, tmp_path: Path) -> None:
        root, app = gui
        directory = tmp_path / "keys"
        app.fields["keygen_out"].set(str(directory))
        app.fields["keygen_bits"].set("512")
        output = run(app, root, "keygen")

        assert "exit code: 0" in output
        for name in ("aes.key", "mac.key", "rsa_private.key"):
            path = directory / name
            assert path.is_file()
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600, name
            assert path.read_text(encoding="ascii").strip() not in output, name
        assert (directory / "rsa_public.key").is_file()

    def test_encrypt_requires_force_to_overwrite(gui, keys, tmp_path: Path) -> None:
        root, app = gui
        source = tmp_path / "plain.bin"
        source.write_bytes(b"payload" * 8)
        container = tmp_path / "plain.enc"
        app.fields["encrypt_file"].set(str(source))
        app.fields["encrypt_keys"].set(str(keys))
        app.fields["encrypt_out"].set(str(container))

        first = run(app, root, "encrypt")
        assert "exit code: 0" in first
        stamp = container.stat().st_mtime_ns

        second = run(app, root, "encrypt")
        assert "refusing to overwrite" in second
        assert container.stat().st_mtime_ns == stamp

        app.flags["encrypt_force"].set(True)
        third = run(app, root, "encrypt")
        assert "exit code: 0" in third

    def test_encrypt_decrypt_round_trip(gui, keys, tmp_path: Path) -> None:
        root, app = gui
        source = tmp_path / "plain.bin"
        original = bytes(range(128)) * 3
        source.write_bytes(original)
        container = tmp_path / "plain.enc"
        restored = tmp_path / "plain.dec"

        app.fields["encrypt_file"].set(str(source))
        app.fields["encrypt_keys"].set(str(keys))
        app.fields["encrypt_out"].set(str(container))
        assert "exit code: 0" in run(app, root, "encrypt")

        app.fields["decrypt_file"].set(str(container))
        app.fields["decrypt_keys"].set(str(keys))
        app.fields["decrypt_out"].set(str(restored))
        assert "exit code: 0" in run(app, root, "decrypt")

        assert restored.read_bytes() == original
        assert stat.S_IMODE(os.stat(restored).st_mode) == 0o600

    def test_hash_and_hmac_match_the_reference(gui, keys, tmp_path: Path) -> None:
        root, app = gui
        source = tmp_path / "plain.bin"
        data = b"reference check" * 5
        source.write_bytes(data)

        app.fields["hash_file"].set(str(source))
        digest = hashlib.sha256(data).hexdigest()
        assert digest in run(app, root, "hash")

        app.fields["hmac_file"].set(str(source))
        app.fields["hmac_mackey"].set(str(keys / "mac.key"))
        mac_key = bytes.fromhex((keys / "mac.key").read_text(encoding="ascii").strip())
        tag = hmac.new(mac_key, data, hashlib.sha256).hexdigest()
        assert tag in run(app, root, "hmac")

    def test_sign_and_verify_detect_tampering(gui, keys, tmp_path: Path) -> None:
        root, app = gui
        source = tmp_path / "plain.bin"
        original = b"sign this exactly"
        source.write_bytes(original)
        signature = tmp_path / "plain.sig"

        app.fields["sign_file"].set(str(source))
        app.fields["sign_priv"].set(str(keys / "rsa_private.key"))
        app.fields["sign_out"].set(str(signature))
        assert "exit code: 0" in run(app, root, "sign")
        assert signature.is_file()

        app.fields["verify_file"].set(str(source))
        app.fields["verify_sig"].set(str(signature))
        app.fields["verify_pub"].set(str(keys / "rsa_public.key"))
        assert "VALID" in run(app, root, "verify")

        source.write_bytes(original + b"!")
        assert "INVALID" in run(app, root, "verify")

    def test_all_and_cli_tabs(gui, keys, tmp_path: Path) -> None:
        root, app = gui
        source = tmp_path / "plain.bin"
        data = b"all and cli" * 4
        source.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()

        app.fields["all_file"].set(str(source))
        app.fields["all_keys"].set(str(keys))
        output = run(app, root, "all")
        assert "exit code: 0" in output
        assert digest in output
        assert "signature check: VALID" in output

        app.fields["cli_command"].set(f'hash "{source}"')
        assert digest in run(app, root, "cli")

    def test_busy_indicator_and_live_event_loop(gui, tmp_path: Path) -> None:
        root, app = gui
        big = tmp_path / "big.bin"
        big.write_bytes(os.urandom(256 * 1024))
        app.fields["hash_file"].set(str(big))

        app.buttons["hash"].invoke()
        assert app.busy.winfo_manager() == "grid"
        assert str(app.buttons["hash"]["state"]) == "disabled"

        ticks: list[int] = []
        root.after(0, lambda: ticks.append(1))
        wait(app, root)

        assert ticks == [1], "the Tk event loop did not run during the job"
        assert app.busy.winfo_manager() == ""
        assert str(app.buttons["hash"]["state"]) == "normal"
        assert hashlib.sha256(big.read_bytes()).hexdigest() in app.output_text()
