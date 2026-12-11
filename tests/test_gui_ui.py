"""Construction and behaviour tests for the tkinter GUI (G3).

The tests drive real widgets, so they need a display.  Policy:

* if Tk already works, the tests run directly and every window stays withdrawn
  (``root.withdraw()``), so no visible window ever appears during pytest;
* if Tk cannot connect to a display and ``xvfb-run`` is installed, the whole
  file is re-run in a child pytest under ``xvfb-run`` and one parent test
  asserts that the child succeeded;
* if neither is possible the file is skipped with an explicit reason.

All cryptographic work is stubbed except in the one test that exercises the
real worker thread, so the file runs in well under a second.
"""

from __future__ import annotations

import ast
import gc
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# Collection must not fail on a runner without python3-tk: if tkinter is not
# installed, skip this whole file with an explicit reason instead of raising
# ImportError while pytest is still collecting.  pytest 9.1+ only treats
# ModuleNotFoundError as "missing" inside importorskip, so a partially
# installed tkinter (ImportError from the C extension) is caught explicitly.
try:
    tkinter = pytest.importorskip(
        "tkinter",
        reason=(
            "tkinter is missing (install the system package python3-tk); "
            "skipping the GUI tests"
        ),
    )
except ImportError:
    pytest.skip(
        "tkinter is missing or cannot be loaded (install the system package "
        "python3-tk); skipping the GUI tests",
        allow_module_level=True,
    )

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cse242crypto import filetool  # noqa: E402
from gui import controller  # noqa: E402


def _display_works() -> bool:
    """True when a Tk root can actually be created."""

    try:
        root = tkinter.Tk()
    except Exception:
        return False
    root.withdraw()
    root.destroy()
    return True


_DISPLAY_OK = _display_works()
_XVFB_CHILD = os.environ.get("CSE242_GUI_XVFB_CHILD") == "1"

if not _DISPLAY_OK and not _XVFB_CHILD:
    if shutil.which("xvfb-run") is None:
        pytest.skip(
            "no usable Tk display and xvfb-run is not installed; install the "
            "'xvfb' system package (Debian/Ubuntu) to run the GUI tests",
            allow_module_level=True,
        )

    def test_ui_suite_runs_under_xvfb() -> None:
        """Re-run this file in a child pytest whose display comes from xvfb-run."""

        env = dict(os.environ)
        env["CSE242_GUI_XVFB_CHILD"] = "1"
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
            timeout=600,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr

else:
    from gui import app as gui_app  # noqa: E402

    # ---------------------------------------------------------------------
    # Fixtures and stubs
    # ---------------------------------------------------------------------

    _CREATED: list = []

    @pytest.fixture()
    def tk_root():
        root = tkinter.Tk()
        root.withdraw()
        try:
            yield root
        finally:
            # Destroy the applications first, then collect their tkinter
            # variables while the Tcl interpreter still exists; otherwise
            # Variable.__del__ runs against a destroyed interpreter and pytest
            # reports an unraisable exception.
            for application in _CREATED:
                application.destroy()
            _CREATED.clear()
            gc.collect()
            root.destroy()

    class StubRunner:
        """Records argv and lets a test decide when the worker "finishes"."""

        def __init__(self, exit_code: int = 0, stdout: str = "", stderr: str = ""):
            self.exit_code = exit_code
            self.stdout = stdout
            self.stderr = stderr
            self.calls: list[list[str]] = []
            self.callbacks: list = []
            self.real_threads: list = []

        def run(self, argv):
            self.calls.append([str(item) for item in argv])
            return controller.CommandResult(
                argv=tuple(str(item) for item in argv),
                exit_code=self.exit_code,
                stdout=self.stdout,
                stderr=self.stderr,
            )

        def run_async(self, argv, callback):
            self.calls.append([str(item) for item in argv])
            self.callbacks.append(callback)

            class FakeThread:
                daemon = True

                def join(self, timeout=None):
                    return None

            return FakeThread()

        def finish(self, index: int = -1) -> None:
            callback = self.callbacks[index]
            callback(
                controller.CommandResult(
                    argv=("stub",),
                    exit_code=self.exit_code,
                    stdout=self.stdout,
                    stderr=self.stderr,
                )
            )

    def make_app(root, runner=None, async_runner=None, terminal_finder=None):
        stub = runner
        application = gui_app.App(
            root,
            runner=stub.run if stub else None,
            async_runner=stub.run_async if stub else async_runner,
            terminal_finder=terminal_finder,
        )
        application.pack(fill="both", expand=True)
        _CREATED.append(application)
        root.update_idletasks()
        return application

    # ---------------------------------------------------------------------
    # Construction
    # ---------------------------------------------------------------------

    def test_tabs_are_present(tk_root) -> None:
        app = make_app(tk_root, StubRunner())
        titles = [app.notebook.tab(tab, "text") for tab in app.notebook.tabs()]
        assert titles == [
            "Keys",
            "Encrypt",
            "Decrypt",
            "Hash",
            "HMAC",
            "Sign",
            "Verify",
            "All",
            "CLI",
        ]

    def test_output_pane_is_read_only(tk_root) -> None:
        app = make_app(tk_root, StubRunner())
        assert str(app.output.cget("state")) == "disabled"
        app.output.configure(state="normal")
        app.output.insert("1.0", "typed")
        app.output.configure(state="disabled")
        assert "typed" in app.output_text()

    def test_busy_indicator_starts_hidden(tk_root) -> None:
        app = make_app(tk_root, StubRunner())
        assert app.busy.winfo_manager() == ""
        assert app._busy is False

    # ---------------------------------------------------------------------
    # Argument construction from form values
    # ---------------------------------------------------------------------

    def test_hash_button_calls_the_controller(tk_root, tmp_path: Path) -> None:
        target = tmp_path / "data.bin"
        target.write_bytes(b"x")
        digest = filetool.hash_file(target).hex()
        stub = StubRunner(stdout=digest + "\n")
        app = make_app(tk_root, stub)

        app.fields["hash_file"].set(str(target))
        app.buttons["hash"].invoke()

        assert stub.calls == [["hash", str(target)]]
        stub.finish()
        app._drain()
        assert digest in app.output_text()
        assert "exit code: 0" in app.output_text()

    def test_keygen_passes_bits_and_force(tk_root, tmp_path: Path) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        app.fields["keygen_out"].set(str(tmp_path / "keys"))
        app.fields["keygen_bits"].set("1024")
        app.buttons["keygen"].invoke()
        assert stub.calls[-1] == [
            "keygen",
            "--out",
            str(tmp_path / "keys"),
            "--bits",
            "1024",
        ]
        # Buttons are disabled while a job runs, so a run must finish first.
        stub.finish()
        app._drain()
        app.flags["keygen_force"].set(True)
        app.buttons["keygen"].invoke()
        assert stub.calls[-1][-1] == "--force"

    def test_force_checkbox_is_off_by_default(tk_root, tmp_path: Path) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        assert app.flags["encrypt_force"].get() is False
        assert app.flags["decrypt_force"].get() is False
        assert app.flags["sign_force"].get() is False
        assert app.flags["all_force"].get() is False

        app.fields["encrypt_file"].set(str(tmp_path / "a.txt"))
        app.fields["encrypt_keys"].set(str(tmp_path / "keys"))
        app.buttons["encrypt"].invoke()
        assert "--force" not in stub.calls[-1]
        stub.finish()
        app._drain()

        app.flags["encrypt_force"].set(True)
        app.buttons["encrypt"].invoke()
        assert "--force" in stub.calls[-1]

    def test_encrypt_accepts_key_files_when_no_directory(tk_root, tmp_path: Path) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        app.fields["encrypt_file"].set(str(tmp_path / "a.txt"))
        app.fields["encrypt_key"].set(str(tmp_path / "aes.key"))
        app.fields["encrypt_mackey"].set(str(tmp_path / "mac.key"))
        app.fields["encrypt_out"].set(str(tmp_path / "a.enc"))
        app.buttons["encrypt"].invoke()
        assert stub.calls[-1] == [
            "encrypt",
            str(tmp_path / "a.txt"),
            "--key",
            str(tmp_path / "aes.key"),
            "--mackey",
            str(tmp_path / "mac.key"),
            "-o",
            str(tmp_path / "a.enc"),
        ]

    def test_verify_uses_signature_and_public_key(tk_root, tmp_path: Path) -> None:
        stub = StubRunner(stdout="VALID\n")
        app = make_app(tk_root, stub)
        app.fields["verify_file"].set(str(tmp_path / "a.txt"))
        app.fields["verify_sig"].set(str(tmp_path / "a.txt.sig"))
        app.fields["verify_pub"].set(str(tmp_path / "rsa_public.key"))
        app.buttons["verify"].invoke()
        assert stub.calls[-1] == [
            "verify",
            str(tmp_path / "a.txt"),
            str(tmp_path / "a.txt.sig"),
            "--pub",
            str(tmp_path / "rsa_public.key"),
        ]
        stub.finish()
        app._drain()
        assert "VALID" in app.output_text()

    def test_all_requires_a_keys_directory(tk_root, tmp_path: Path) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        app.fields["all_file"].set(str(tmp_path / "a.txt"))
        app.buttons["all"].invoke()
        assert stub.calls == []
        assert "error:" in app.output_text()
        assert "keys" in app.output_text().lower()

    # ---------------------------------------------------------------------
    # Clean errors (never a traceback)
    # ---------------------------------------------------------------------

    def test_missing_field_reports_clean_error(tk_root) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        app.buttons["hash"].invoke()
        text = app.output_text()
        assert text.startswith("error:")
        assert "Traceback" not in text
        assert stub.calls == []

    def test_missing_encrypt_keys_reports_clean_error(tk_root, tmp_path: Path) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        app.fields["encrypt_file"].set(str(tmp_path / "a.txt"))
        app.buttons["encrypt"].invoke()
        assert "error:" in app.output_text()
        assert "key" in app.output_text().lower()
        assert stub.calls == []

    def test_cli_tab_rejects_unbalanced_quotes(tk_root) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        app.fields["cli_command"].set("hash 'unterminated")
        app.buttons["cli"].invoke()
        assert "error:" in app.output_text()
        assert "quote" in app.output_text().lower()
        assert stub.calls == []

    # ---------------------------------------------------------------------
    # Worker thread, busy indicator and UI-thread marshalling
    # ---------------------------------------------------------------------

    def test_busy_indicator_is_shown_while_a_job_runs(tk_root, tmp_path: Path) -> None:
        stub = StubRunner(stdout="done\n")
        app = make_app(tk_root, stub)
        app.fields["hash_file"].set(str(tmp_path / "a.txt"))
        app.buttons["hash"].invoke()

        assert app._busy is True
        assert app.busy.winfo_manager() == "grid"
        assert str(app.buttons["hash"]["state"]) == "disabled"
        assert str(app.buttons["verify"]["state"]) == "disabled"

        stub.finish()
        app._drain()
        assert app._busy is False
        assert app.busy.winfo_manager() == ""
        assert str(app.buttons["hash"]["state"]) == "normal"

    def test_result_is_not_shown_until_the_queue_is_drained(
        tk_root, tmp_path: Path
    ) -> None:
        stub = StubRunner(stdout="abcdef\n")
        app = make_app(tk_root, stub)
        app.fields["hash_file"].set(str(tmp_path / "a.txt"))
        app.buttons["hash"].invoke()
        before = app.output_text()
        assert "abcdef" not in before

        stub.finish()  # the worker "runs", but only enqueues the result
        assert "abcdef" not in app.output_text()

        app._drain()  # the UI thread picks it up
        assert "abcdef" in app.output_text()

    def test_real_worker_thread_does_not_touch_widgets(
        tk_root, tmp_path: Path
    ) -> None:
        target = tmp_path / "real.txt"
        target.write_bytes(b"real worker")
        digest = filetool.hash_file(target).hex()
        app = make_app(tk_root, terminal_finder=lambda: None)
        app.fields["hash_file"].set(str(target))
        app.buttons["hash"].invoke()

        before = app.output_text()
        result = app._queue.get(timeout=60)  # blocks until the thread delivers
        assert digest not in app.output_text()
        assert app.output_text() == before

        app._queue.put(result)
        app._drain()
        assert digest in app.output_text()

    # ---------------------------------------------------------------------
    # CLI tab and interactive mode
    # ---------------------------------------------------------------------

    def test_cli_tab_splits_quoted_arguments(tk_root, tmp_path: Path) -> None:
        stub = StubRunner()
        app = make_app(tk_root, stub)
        target = tmp_path / "with space.txt"
        app.fields["cli_command"].set(f'hash "{target}"')
        app.buttons["cli"].invoke()
        assert stub.calls == [["hash", str(target)]]

    def test_cli_result_shows_exit_code_and_streams(tk_root) -> None:
        stub = StubRunner(exit_code=1, stderr="error: nope\n")
        app = make_app(tk_root, stub)
        app.fields["cli_command"].set("hash missing.txt")
        app.buttons["cli"].invoke()
        stub.finish()
        app._drain()
        text = app.output_text()
        assert "exit code: 1" in text
        assert "error: nope" in text

    def test_interactive_button_without_terminal_reports_clean_error(tk_root) -> None:
        app = make_app(tk_root, StubRunner(), terminal_finder=lambda: None)
        app.buttons["interactive"].invoke()
        text = app.output_text()
        assert "error:" in text
        assert "terminal" in text.lower()
        assert "Traceback" not in text

    def test_interactive_button_launches_the_real_cli(tk_root, monkeypatch) -> None:
        launched: list[list[str]] = []

        def fake_popen(argv, **kwargs):
            launched.append(list(argv))

            class Fake:
                pid = 1234

            return Fake()

        monkeypatch.setattr(gui_app.subprocess, "Popen", fake_popen)
        app = make_app(
            tk_root,
            StubRunner(),
            terminal_finder=lambda: ["/usr/bin/xterm", "-e"],
        )
        app.buttons["interactive"].invoke()
        assert launched == [
            ["/usr/bin/xterm", "-e", sys.executable, "-m", "cse242crypto"]
        ]

    def test_find_terminal_returns_none_when_nothing_is_installed(
        monkeypatch,
    ) -> None:
        monkeypatch.setattr(gui_app.shutil, "which", lambda name: None)
        assert gui_app.find_terminal() is None

    def test_find_terminal_uses_a_known_emulator(monkeypatch) -> None:
        def fake_which(name: str) -> str | None:
            return "/usr/bin/xterm" if name == "xterm" else None

        monkeypatch.setattr(gui_app.shutil, "which", fake_which)
        assert gui_app.find_terminal() == ["/usr/bin/xterm", "-e"]

    # ---------------------------------------------------------------------
    # Static guarantees for gui/app.py
    # ---------------------------------------------------------------------

    def _app_tree() -> ast.Module:
        source = (REPO_ROOT / "gui" / "app.py").read_text(encoding="utf-8")
        return ast.parse(source)

    def test_app_has_no_forbidden_imports() -> None:
        forbidden = {
            "hashlib",
            "hmac",
            "cryptography",
            "Crypto",
            "random",
            "math",
            "sympy",
            "gmpy2",
            "cse242crypto",
        }
        for node in ast.walk(_app_tree()):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden
            elif isinstance(node, ast.ImportFrom):
                root = (node.module or "").split(".")[0]
                assert root not in forbidden
                # Only the standard library and the sibling controller may be
                # imported; the package itself is reached exclusively through
                # ``gui.controller``.
                assert root in {
                    "__future__",
                    "os",
                    "queue",
                    "shlex",
                    "shutil",
                    "subprocess",
                    "sys",
                    "tkinter",
                } or node.level >= 1

    def test_app_never_opens_files_itself() -> None:
        banned = {"open", "read_text", "read_bytes", "write_text", "write_bytes"}
        for node in ast.walk(_app_tree()):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in banned, node.func.id

    def test_app_delegates_to_the_controller() -> None:
        source = (REPO_ROOT / "gui" / "app.py").read_text(encoding="utf-8")
        assert "controller.run" in source
        assert "controller.build_" in source
