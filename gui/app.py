"""tkinter front end for the ``cse242crypto`` file tool.

The window is a thin shell around :mod:`gui.controller`:

* every tab collects file paths and a few checkboxes, calls one
  ``controller.build_*`` function and passes the resulting argv to
  ``controller.run``;
* the CLI tab types a command line and runs it through the same entry point;
* nothing here opens, reads or formats key material.  The GUI only displays
  what the command itself printed, which the file tool limits to paths, hex
  hashes and hex tags.

Threading rule: the worker thread (``controller.run_async``) may only put a
result into :attr:`App._queue`, which is thread-safe.  Every widget is updated
from :meth:`App._drain`, which runs on the Tk main loop via ``after``.
"""

from __future__ import annotations

import os
import queue
import shlex
import shutil
import subprocess
import sys
import tkinter
from tkinter import filedialog, ttk

from . import controller

__all__ = ["App", "find_terminal", "main"]

POLL_MS = 50

TAB_TITLES = (
    "Keys",
    "Encrypt",
    "Decrypt",
    "Hash",
    "HMAC",
    "Sign",
    "Verify",
    "All",
    "CLI",
)


def find_terminal() -> list[str] | None:
    """Return an argv prefix that opens a terminal, or ``None``.

    Each candidate is passed the flag that makes it run the rest of the
    command line instead of opening its default shell.  Only the first
    installed emulator is used.
    """

    candidates = (
        ("x-terminal-emulator", ["-e"]),
        ("gnome-terminal", ["--"]),
        ("konsole", ["-e"]),
        ("xfce4-terminal", ["-x"]),
        ("xterm", ["-e"]),
    )
    for name, flag in candidates:
        path = shutil.which(name)
        if path:
            return [path, *flag]
    return None


class App(ttk.Frame):
    """The whole window: one notebook, one output pane, one status bar.

    ``runner``, ``async_runner`` and ``terminal_finder`` exist so tests can
    replace the process, the thread and the terminal lookup.  The defaults are
    the real controller functions.
    """

    def __init__(
        self,
        master: tkinter.Misc,
        runner=None,
        async_runner=None,
        terminal_finder=None,
    ) -> None:
        super().__init__(master, padding=8)
        self._runner = runner or controller.run
        self._async_runner = async_runner or controller.run_async
        self._terminal_finder = terminal_finder or find_terminal

        self._queue: queue.Queue[controller.CommandResult] = queue.Queue()
        self._busy = False

        self.fields: dict[str, tkinter.StringVar] = {}
        self.flags: dict[str, tkinter.BooleanVar] = {}
        self.buttons: dict[str, ttk.Button] = {}

        self.status_var = tkinter.StringVar(value="ready")
        self._build_layout()

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def _build_layout(self) -> None:
        header = ttk.Label(
            self,
            text="cse242crypto",
            font=("TkDefaultFont", 16, "bold"),
        )
        header.grid(row=0, column=0, sticky="w")
        ttk.Label(
            self,
            text=(
                "Encrypt, decrypt, hash, MAC and sign files.  The tool never "
                "shows key material in this window."
            ),
        ).grid(row=1, column=0, sticky="w", pady=(0, 6))

        self.notebook = ttk.Notebook(self)
        self.notebook.grid(row=2, column=0, sticky="nsew")

        builders = (
            self._build_keys_tab,
            self._build_encrypt_tab,
            self._build_decrypt_tab,
            self._build_hash_tab,
            self._build_hmac_tab,
            self._build_sign_tab,
            self._build_verify_tab,
            self._build_all_tab,
            self._build_cli_tab,
        )
        for title, builder in zip(TAB_TITLES, builders):
            frame = ttk.Frame(self.notebook, padding=10)
            self.notebook.add(frame, text=title)
            builder(frame)

        output_frame = ttk.LabelFrame(self, text="Output", padding=6)
        output_frame.grid(row=3, column=0, sticky="nsew", pady=(8, 4))
        self.output = tkinter.Text(
            output_frame, height=12, wrap="word", state="disabled"
        )
        scroll = ttk.Scrollbar(
            output_frame, orient="vertical", command=self.output.yview
        )
        self.output.configure(yscrollcommand=scroll.set)
        self.output.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)

        status_row = ttk.Frame(self)
        status_row.grid(row=4, column=0, sticky="ew")
        self.busy = ttk.Progressbar(status_row, mode="indeterminate", length=140)
        self.busy.grid(row=0, column=0, sticky="w")
        self.busy.grid_remove()
        self.busy_label = ttk.Label(status_row, text="")
        self.busy_label.grid(row=0, column=1, sticky="w", padx=(6, 12))
        ttk.Label(status_row, textvariable=self.status_var).grid(
            row=0, column=2, sticky="w"
        )

        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=3)
        self.rowconfigure(3, weight=2)

    # -- field helpers -------------------------------------------------

    def _path_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        key: str,
        kind: str = "open",
    ) -> tkinter.StringVar:
        variable = tkinter.StringVar()
        self.fields[key] = variable
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=2)
        entry = ttk.Entry(parent, textvariable=variable, width=46)
        entry.grid(row=row, column=1, sticky="ew", padx=(6, 6), pady=2)
        ttk.Button(
            parent,
            text="Browse…",
            command=lambda: self._browse(variable, kind),
        ).grid(row=row, column=2, sticky="w", pady=2)
        return variable

    def _browse(self, variable: tkinter.StringVar, kind: str) -> None:
        if kind == "dir":
            chosen = filedialog.askdirectory()
        elif kind == "save":
            chosen = filedialog.asksaveasfilename()
        else:
            chosen = filedialog.askopenfilename()
        if chosen:
            variable.set(chosen)

    def _force_check(
        self, parent: ttk.Frame, row: int, key: str, text: str
    ) -> tkinter.BooleanVar:
        variable = tkinter.BooleanVar(value=False)
        self.flags[key] = variable
        ttk.Checkbutton(parent, text=text, variable=variable).grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(6, 2)
        )
        return variable

    def _action_button(
        self, parent: ttk.Frame, row: int, name: str, text: str, handler
    ) -> ttk.Button:
        button = ttk.Button(parent, text=text, command=handler)
        button.grid(row=row, column=0, columnspan=2, sticky="w", pady=(8, 2))
        self.buttons[name] = button
        return button

    # -- tabs ----------------------------------------------------------

    def _build_keys_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "Keys directory:", "keygen_out", kind="dir")
        ttk.Label(parent, text="RSA size (bits):").grid(
            row=1, column=0, sticky="w", pady=2
        )
        bits = tkinter.StringVar(value="2048")
        self.fields["keygen_bits"] = bits
        ttk.Entry(parent, textvariable=bits, width=10).grid(
            row=1, column=1, sticky="w", padx=(6, 0), pady=2
        )
        self._force_check(
            parent, 2, "keygen_force", "Overwrite an existing key set (--force)"
        )
        ttk.Label(
            parent,
            text=(
                "Writes aes.key, mac.key, rsa_private.key and rsa_public.key. "
                "Secret files are created with mode 0600."
            ),
            wraplength=520,
            justify="left",
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 0))
        self._action_button(parent, 4, "keygen", "Generate keys", self._on_keygen)

    def _build_encrypt_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File to encrypt:", "encrypt_file")
        self._path_row(parent, 1, "Keys directory:", "encrypt_keys", kind="dir")
        self._path_row(parent, 2, "…or AES key file:", "encrypt_key")
        self._path_row(parent, 3, "…or MAC key file:", "encrypt_mackey")
        self._path_row(parent, 4, "Output (optional):", "encrypt_out", kind="save")
        self._force_check(
            parent, 5, "encrypt_force", "Overwrite an existing output file (--force)"
        )
        ttk.Label(
            parent,
            text="Use the keys directory, or both key files — not both.",
            justify="left",
        ).grid(row=6, column=0, columnspan=3, sticky="w", pady=(4, 0))
        self._action_button(parent, 7, "encrypt", "Encrypt", self._on_encrypt)

    def _build_decrypt_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File to decrypt:", "decrypt_file")
        self._path_row(parent, 1, "Keys directory:", "decrypt_keys", kind="dir")
        self._path_row(parent, 2, "…or AES key file:", "decrypt_key")
        self._path_row(parent, 3, "…or MAC key file:", "decrypt_mackey")
        self._path_row(parent, 4, "Output (optional):", "decrypt_out", kind="save")
        self._force_check(
            parent, 5, "decrypt_force", "Overwrite an existing output file (--force)"
        )
        ttk.Label(
            parent,
            text=(
                "The MAC is verified before decryption; a wrong key or a "
                "modified file is reported as an error."
            ),
            wraplength=520,
            justify="left",
        ).grid(row=6, column=0, columnspan=3, sticky="w", pady=(4, 0))
        self._action_button(parent, 7, "decrypt", "Decrypt", self._on_decrypt)

    def _build_hash_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File:", "hash_file")
        self._action_button(parent, 1, "hash", "Compute SHA-256", self._on_hash)

    def _build_hmac_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File:", "hmac_file")
        self._path_row(parent, 1, "MAC key file:", "hmac_mackey")
        self._action_button(parent, 2, "hmac", "Compute HMAC-SHA256", self._on_hmac)

    def _build_sign_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File to sign:", "sign_file")
        self._path_row(parent, 1, "Private key:", "sign_priv")
        self._path_row(parent, 2, "Signature output (optional):", "sign_out", kind="save")
        self._force_check(
            parent, 3, "sign_force", "Overwrite an existing signature (--force)"
        )
        self._action_button(parent, 4, "sign", "Sign", self._on_sign)

    def _build_verify_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File:", "verify_file")
        self._path_row(parent, 1, "Signature file:", "verify_sig")
        self._path_row(parent, 2, "Public key:", "verify_pub")
        self._action_button(parent, 3, "verify", "Verify", self._on_verify)

    def _build_all_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "File:", "all_file")
        self._path_row(parent, 1, "Keys directory:", "all_keys", kind="dir")
        self._force_check(
            parent, 2, "all_force", "Overwrite existing outputs (--force)"
        )
        ttk.Label(
            parent,
            text="Encrypt, HMAC, hash and sign the same file in one run.",
            justify="left",
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 0))
        self._action_button(parent, 4, "all", "Run all", self._on_all)

    def _build_cli_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        ttk.Label(
            parent,
            text="Type the arguments after `python -m cse242crypto`:",
        ).grid(row=0, column=0, sticky="w", pady=(0, 4))
        command = tkinter.StringVar()
        self.fields["cli_command"] = command
        entry = ttk.Entry(parent, textvariable=command, width=60)
        entry.grid(row=1, column=0, sticky="ew")
        entry.bind("<Return>", lambda event: self._on_cli())
        ttk.Label(
            parent,
            text="Example: hash README.md",
            foreground="#555555",
        ).grid(row=2, column=0, sticky="w", pady=(2, 0))
        self._action_button(parent, 3, "cli", "Run command", self._on_cli)
        interactive = ttk.Button(
            parent,
            text="Open interactive mode in a terminal",
            command=self._on_interactive,
        )
        interactive.grid(row=4, column=0, sticky="w", pady=(4, 0))
        self.buttons["interactive"] = interactive
        ttk.Label(
            parent,
            text=(
                "Interactive mode asks for a file name and needs a real "
                "terminal, so it opens in a separate window."
            ),
            wraplength=520,
            justify="left",
        ).grid(row=5, column=0, sticky="w", pady=(4, 0))

    # ------------------------------------------------------------------
    # Handlers — build argv from the form, then start the job
    # ------------------------------------------------------------------

    def _on_keygen(self) -> None:
        self._submit(
            lambda: controller.build_keygen(
                self.fields["keygen_out"].get(),
                bits=self.fields["keygen_bits"].get(),
                force=self.flags["keygen_force"].get(),
            )
        )

    def _on_encrypt(self) -> None:
        self._submit(
            lambda: controller.build_encrypt(
                self.fields["encrypt_file"].get(),
                keys_dir=self.fields["encrypt_keys"].get(),
                key=self.fields["encrypt_key"].get(),
                mackey=self.fields["encrypt_mackey"].get(),
                output=self.fields["encrypt_out"].get(),
                force=self.flags["encrypt_force"].get(),
            )
        )

    def _on_decrypt(self) -> None:
        self._submit(
            lambda: controller.build_decrypt(
                self.fields["decrypt_file"].get(),
                keys_dir=self.fields["decrypt_keys"].get(),
                key=self.fields["decrypt_key"].get(),
                mackey=self.fields["decrypt_mackey"].get(),
                output=self.fields["decrypt_out"].get(),
                force=self.flags["decrypt_force"].get(),
            )
        )

    def _on_hash(self) -> None:
        self._submit(lambda: controller.build_hash(self.fields["hash_file"].get()))

    def _on_hmac(self) -> None:
        self._submit(
            lambda: controller.build_hmac(
                self.fields["hmac_file"].get(),
                mackey=self.fields["hmac_mackey"].get(),
            )
        )

    def _on_sign(self) -> None:
        self._submit(
            lambda: controller.build_sign(
                self.fields["sign_file"].get(),
                priv=self.fields["sign_priv"].get(),
                output=self.fields["sign_out"].get(),
                force=self.flags["sign_force"].get(),
            )
        )

    def _on_verify(self) -> None:
        self._submit(
            lambda: controller.build_verify(
                self.fields["verify_file"].get(),
                signature=self.fields["verify_sig"].get(),
                pub=self.fields["verify_pub"].get(),
            )
        )

    def _on_all(self) -> None:
        self._submit(
            lambda: controller.build_all(
                self.fields["all_file"].get(),
                keys_dir=self.fields["all_keys"].get(),
                force=self.flags["all_force"].get(),
            )
        )

    def _on_cli(self) -> None:
        try:
            argv = controller.split_command_line(self.fields["cli_command"].get())
        except ValueError as exc:
            self._show_error(str(exc))
            return
        self._start(argv)

    def _on_interactive(self) -> None:
        command = self._terminal_finder()
        if command is None:
            self._show_error(
                "no terminal emulator found; run `python -m cse242crypto` in a "
                "terminal window instead"
            )
            return
        argv = [*command, sys.executable, "-m", "cse242crypto"]
        try:
            subprocess.Popen(argv, cwd=os.getcwd())
        except OSError as exc:
            self._show_error(f"could not start a terminal: {exc}")
            return
        self._append("started in a new terminal: " + " ".join(argv))

    # ------------------------------------------------------------------
    # Job plumbing
    # ------------------------------------------------------------------

    def _submit(self, builder) -> None:
        """Build argv from the form and run it, or show a clean error."""

        try:
            argv = builder()
        except ValueError as exc:
            self._show_error(str(exc))
            return
        self._start(argv)

    def _start(self, argv: list[str]) -> None:
        command = " ".join(shlex.quote(argument) for argument in argv)
        self._append(f"$ python -m cse242crypto {command}")
        self._set_busy(True)
        self.status_var.set("working…")

        def deliver(result: controller.CommandResult) -> None:
            # Called from the worker thread: only thread-safe operations here.
            self._queue.put(result)

        try:
            self._async_runner(list(argv), deliver)
        except Exception as exc:  # a failed thread start must not freeze the UI
            self._set_busy(False)
            self._show_error(f"could not start the job: {exc}")
            return
        self.after(POLL_MS, self._drain)

    def _drain(self) -> None:
        """Move finished results onto the UI thread (scheduled with after)."""

        while True:
            try:
                result = self._queue.get_nowait()
            except queue.Empty:
                break
            self._finish(result)
        if self._busy:
            self.after(POLL_MS, self._drain)

    def _finish(self, result: controller.CommandResult) -> None:
        self._append(controller.describe(result))
        self._set_busy(False)
        if result.ok:
            self.status_var.set("done")
        else:
            self.status_var.set(f"failed (exit code {result.exit_code})")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        if busy:
            self.busy.grid()
            self.busy.start(12)
        else:
            self.busy.stop()
            self.busy.grid_remove()
        state = "disabled" if busy else "normal"
        for button in list(self.buttons.values()):
            button.configure(state=state)
        self.busy_label.configure(text="working…" if busy else "")

    # ------------------------------------------------------------------
    # Output pane
    # ------------------------------------------------------------------

    def _append(self, text: str) -> None:
        self.output.configure(state="normal")
        if self.output.get("1.0", "end-1c"):
            self.output.insert("end", "\n\n")
        self.output.insert("end", text)
        self.output.see("end")
        self.output.configure(state="disabled")

    def _show_error(self, message: str) -> None:
        self._append(f"error: {message}")
        self.status_var.set("invalid input")

    def output_text(self) -> str:
        """Return the contents of the output pane (for tests)."""

        return self.output.get("1.0", "end-1c")


def main() -> int:
    """Open the window and run the Tk main loop."""

    root = tkinter.Tk()
    root.title("cse242crypto")
    root.minsize(820, 640)
    try:
        ttk.Style().theme_use("clam")
    except tkinter.TclError:
        pass
    app = App(root)
    app.pack(fill="both", expand=True)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
