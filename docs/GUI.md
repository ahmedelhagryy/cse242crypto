# Desktop GUI (optional)

A small tkinter front end for the file tool. It is **optional**: the graded
deliverable is the command-line tool, and the GUI merely calls the same public
functions. Nothing under `cse242crypto/` or `tests/` was changed to add it, and
the GUI contains no cryptography of its own.

## Why it exists

The command line is precise but unfriendly: eight subcommands, several key
files, and paths that are easy to mistype. The GUI turns each subcommand into a
form with file pickers, and adds a CLI tab so a command can still be typed
exactly as in the shell.

## Requirements

- Python 3.10+ with **tkinter** (stdlib, but a separate system package on many
  distributions: `sudo apt install python3-tk`).
- No extra `pip` packages. tkinter is the only GUI dependency.
- A display for normal use. The tests can run headless through `xvfb-run`.

Check the interpreter before starting:

```bash
python -c "import tkinter; print(tkinter.TkVersion)"
```

## Run it

From the repository root:

```bash
python -m gui
```

or, with the project virtual environment:

```bash
.venv/bin/python -m gui
```

The window opens with nine tabs:

| Tab | What it does | Maps to |
|---|---|---|
| Keys | Generate the RSA key pair, AES key and MAC key into a chosen directory; RSA size and overwrite checkbox | `keygen --out DIR [--bits N] [--force]` |
| Encrypt | Pick a file, a keys directory **or** both key files, optional output | `encrypt FILE …` |
| Decrypt | Same fields; the MAC is verified before decryption | `decrypt FILE …` |
| Hash | SHA-256 of a file | `hash FILE` |
| HMAC | HMAC-SHA256 with a chosen MAC key | `hmac FILE --mackey M` |
| Sign | SHA-256 + RSASSA-PKCS1-v1_5 signature, optional output | `sign FILE --priv P [-o SIG]` |
| Verify | Signature file and public key; prints `VALID` / `INVALID` | `verify FILE SIG --pub P` |
| All | Encrypt + HMAC + hash + sign in one run | `all FILE --keys DIR` |
| CLI | A command line box that runs anything above, plus a button that opens interactive mode in a real terminal | `python -m cse242crypto …` |

The bottom pane shows the exact command that ran, its stdout, its stderr and
the exit code, so the GUI teaches the CLI instead of hiding it.

## Safety rules

- **No secret is ever displayed.** The GUI passes paths to the command layer and
  prints only what the command printed: paths, 64-hex hashes and 64-hex tags.
  It never opens a key file itself (enforced by a test that rejects `open`,
  `read_text` and `read_bytes` in `gui/app.py`).
- **Nothing is overwritten silently.** Every write-capable tab has an
  "Overwrite …" checkbox that maps to the tool's `--force`. It is off by
  default and a test pins that.
- **Errors are text, not tracebacks.** `FileToolError` text appears as
  `error: …`; invalid form input is rejected before anything runs.
- **Modes are the tool's job.** `keygen` creates private files with mode `0600`
  and `decrypt` writes `0600` plaintext; the GUI does not touch file modes.
- **One job at a time.** Run buttons are disabled and a progress bar animates
  while a job runs. The window never freezes: the work happens in a worker
  thread, and results reach the widgets through a thread-safe queue drained by
  `after` on the Tk main loop. No widget is touched from the worker.

## Tests

```bash
.venv/bin/python -m pytest -q tests/test_gui_controller.py
.venv/bin/python -m pytest -q tests/test_gui_ui.py
.venv/bin/python -m pytest -q tests/test_gui_smoke.py
```

- `tests/test_gui_controller.py` covers the non-UI logic (argv building, command
  splitting, in-process execution, threading helper) and needs no display.
- `tests/test_gui_ui.py` builds real widgets with every window withdrawn. If Tk
  cannot reach a display and `xvfb-run` is installed, the file re-runs itself in
  a child pytest under `xvfb-run` and the parent test asserts the child passed.
  If `xvfb-run` is missing the file is **skipped** with the install hint rather
  than failing. Verified in this environment: 24 passed with a display, one
  passing wrapper under `xvfb-run`, and a clean skip when `xvfb-run` is hidden
  from `PATH`.
- `tests/test_gui_smoke.py` drives the real window through the real controller:
  keygen, encrypt/decrypt, hash, HMAC, sign/verify, `all`, the CLI tab, the busy
  indicator and event-loop liveness. It follows the same display policy.

A tick-box checklist for the manual pass on a desktop, with the measured
results of the automated part, is in [GUI_CHECKLIST.md](GUI_CHECKLIST.md).

## Packaging (optional)

`scripts/build_gui.sh` builds a single-file binary with PyInstaller. PyInstaller
is **not** a project dependency and the script never installs it; if it is
missing, the script prints the exact command and exits non-zero:

```bash
.venv/bin/python -m pip install pyinstaller
```

Then:

```bash
scripts/build_gui.sh
./dist/cse242crypto-gui
```

Outputs go to `build/pyinstaller/` and `dist/`, both already in `.gitignore`;
build output is never committed.

Limitations of the packaged binary:

- It runs **only on the operating system and CPU architecture it was built on**.
  PyInstaller does not cross-compile; build separately on Linux, macOS and
  Windows.
- The binary embeds the repository at build time, so paths shown in the window
  are those of the machine that runs it (the tool works with absolute paths,
  which is what the file pickers produce).
- A system `pyinstaller` that belongs to another interpreter (for example
  `/usr/bin/pyinstaller` using the system Python) must not be used: the frozen
  app has to bundle the same virtual environment that passed the tests. The
  script always uses `./.venv/bin/python` unless `PYTHON=` is set.
- In this development environment PyInstaller is **not installed in the
  virtual environment**, so the build path was not executed here; only the
  "missing PyInstaller" branch was run and is shown in the final report.

## Limitations of the GUI itself

- It is a convenience wrapper, not a second implementation: every behaviour,
  every error message and every file mode comes from the command layer.
- Pure-Python AES is slow (roughly 0.09 MiB/s encrypting on the development
  machine), so large files take a while. The window stays responsive, but there
  is no percentage-complete indicator because the library does not report
  progress. CBC also needs the whole file in memory (documented library limit).
- The GUI keeps no session state: keys are files you choose each time.
- Interactive mode is a stdin prompt, so it opens in a real terminal window; if
  no terminal emulator is installed the GUI says so instead of pretending.
- There is no password-based key protection because the library has no KDF; see
  the limitations section of `docs/REPORT.md`.
