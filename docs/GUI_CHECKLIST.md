# GUI test checklist

This checklist has two parts:

- **Part A** is automated and was executed in this development session; the
  numbers below are copied from the run, not estimated.
- **Part B** is the manual pass a person must do on a real desktop, because a
  checklist cannot judge whether a window looks right, whether a file picker
  opened, or whether resizing feels smooth.

The GUI is optional. If Part B cannot be completed before the deadline, say so
in the report; the graded deliverable is the command-line tool and it is
unaffected.

## Part A — automated (run these)

```bash
.venv/bin/python -m pytest -q tests/test_gui_controller.py   # 36 tests, no display needed
.venv/bin/python -m pytest -q tests/test_gui_ui.py           # 24 tests, widgets with stubs
.venv/bin/python -m pytest -q tests/test_gui_smoke.py        # 7 tests, real widgets + real CLI
```

Headless variants (both were exercised):

```bash
env -u DISPLAY .venv/bin/python -m pytest -q tests/test_gui_ui.py     # re-runs under xvfb-run
env -u DISPLAY PATH=/tmp/empty .venv/bin/python -m pytest -q tests/test_gui_ui.py  # skips with a reason
```

### Observed results in this session

| Suite | Result | Time | Notes |
|---|---|---|---|
| `tests/test_gui_controller.py` | **36 passed** | 0.26 s | argv builders, quoting, exit codes, no secrets in `keygen` output |
| `tests/test_gui_ui.py` | **24 passed** | 2.81 s | construction, force checkbox, busy state, queue marshalling, AST guards |
| `tests/test_gui_smoke.py` | **7 passed** | 3.67 s | real window, real keygen/encrypt/decrypt/hash/HMAC/sign/verify/`all`/CLI |
| full suite | **680 passed** | 116.02 s | 613 library + 36 controller + 24 UI + 7 smoke; `tests/test_rules.py` unchanged at 132 |
| `tests/test_gui_ui.py` with `DISPLAY` unset | **1 passed** (wrapper) | 1.27 s | the 24 tests ran in a child pytest under `xvfb-run` |
| `tests/test_gui_ui.py`, no display, no `xvfb-run` | **1 skipped** | 0.03 s | message names the missing `xvfb` package |

### What the automated checks actually assert

| Check | Evidence from the run |
|---|---|
| Keygen writes four files | `aes.key`, `mac.key`, `rsa_private.key`, `rsa_public.key` present |
| Secret files are `0600` | modes `0o600` for all three secret files; public key `0o644` |
| Keygen output leaks nothing | none of the three key-file hex strings appears in the pane |
| Encrypt produces a container | file exists, larger than the IV, differs from plaintext |
| Overwrite is refused by default | `error: refusing to overwrite …` and mtime unchanged |
| `--force` checkbox allows overwrite | second run with the checkbox succeeds |
| Decrypt restores the exact bytes | `restored.read_bytes() == original` |
| Decrypted file is `0600` | mode check on the restored file |
| SHA-256 matches the reference | equal to `hashlib.sha256(data).hexdigest()` |
| HMAC matches the reference | equal to `hmac.new(mac_key, data, sha256).hexdigest()` |
| Sign then verify | `VALID` on the untouched file |
| Tampered file | `INVALID` after one byte is appended |
| Missing keys directory | `error: keys directory not found: …`, no traceback |
| `all` tab | prints the digest, the tag and `signature check: VALID`, exit 0 |
| CLI tab with quotes | `hash "path with space"` runs the right argv |
| Busy state | progress bar gridded and all buttons disabled while running, cleared after |
| Event loop stays live | an `after(0, …)` callback fired during a 256 KiB hash (0.66 s) |
| No widget touched off-thread | result is invisible until the queue is drained on the UI thread |
| No crypto in the GUI | AST test: no `hashlib`/`hmac`/`random`/`math`/`Crypto`/`cse242crypto` import in `gui/app.py` |
| GUI never opens files | AST test: no `open`/`read_text`/`read_bytes`/`write_*` calls in `gui/app.py` |

## Part B — manual, on a real desktop

Tick each item after doing it; record the machine and date under the table.

- [ ] **Start:** `python -m gui` opens a window titled `cse242crypto` with the
      nine tabs Keys, Encrypt, Decrypt, Hash, HMAC, Sign, Verify, All, CLI.
      Nothing is clipped at the default size; the window can be resized smaller
      than 820×640 only down to the configured minimum.
- [ ] **File pickers:** Browse… on a file field opens a file chooser, on a
      directory field (`Keys directory`, `Keys directory` on All) opens a
      directory chooser, and on an output field opens a save dialog. The chosen
      path appears in the entry.
- [ ] **Keygen:** with a new directory and 2048 bits, the progress bar animates
      and the window can be dragged and resized while generation runs. The pane
      ends with `exit code: 0` and lists the four files.
- [ ] **Responsiveness:** hashing a 1 MiB file keeps the window interactive
      (the spinner animates, the window redraws, buttons stay disabled until it
      finishes, then re-enable).
- [ ] **Output pane:** text is read-only (typing inserts nothing), the
      scrollbar works, and long output does not push the buttons off-screen.
- [ ] **CLI tab:** pressing Enter runs the command; a path with spaces works
      when quoted; a bad command shows `usage: …` and exit code 2.
- [ ] **Interactive mode:** the button opens a terminal window that prompts
      `File name to protect:`. On a machine with no terminal emulator the pane
      shows a clean error instead.
- [ ] **Wrong key / corrupted file:** decrypting a container written with a
      different key set prints one `error: …` line, no traceback, and leaves no
      partial output file.
- [ ] **No secrets visible:** after keygen, sign and decrypt, scroll the whole
      pane; no key material appears — only paths, 64-hex digests/tags and
      `VALID`/`INVALID`.
- [ ] **Close mid-job:** closing the window while a job runs exits without a
      traceback (the worker is a daemon thread).
- [ ] **Appearance:** on the presentation machine the fonts, the tab labels and
      the checkboxes are readable in the system theme and at the screen's
      scaling.
- [ ] **Packaging (only if PyInstaller was installed):**
      `scripts/build_gui.sh` produces `dist/cse242crypto-gui`; it starts and
      runs one hash. Confirm it was built on the same OS it runs on.

| Machine | OS / Python | Person | Date | Part B result |
|---|---|---|---|---|
|  |  |  |  |  |

## Known limitation found while writing this checklist

`gui.controller.run` redirects `sys.stdout`/`sys.stderr` while the command runs,
because the file tool prints with `print`. That redirection is **process-wide**,
so if another thread of the same process prints during a job, its text is
captured into the job's output. The GUI itself never prints, and it runs one job
at a time, so this cannot happen in the shipped application; it did show up in
the throw-away smoke driver that printed from the main thread. The GUI-side
mitigation is the single-job rule; fixing it inside the library would mean
changing how every command writes its output, which is out of scope for an
optional front end and would have modified `cse242crypto/`.
