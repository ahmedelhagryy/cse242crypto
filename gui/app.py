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

Presentation: the palette, fonts and ttk styles are centralised in
:data:`THEME` and :meth:`App._configure_theme`.  Styling is the only thing that
lives there — no command, validation or threading behaviour depends on it.
"""

from __future__ import annotations

import os
import queue
import shlex
import shutil
import subprocess
import sys
import tkinter
from tkinter import filedialog, font as tkfont, ttk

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

# Central palette.  Every colour used by the window comes from here so the
# theme cannot drift between widgets.
THEME = {
    "bg": "#0B1120",           # deep navy, window background
    "surface": "#111C2E",      # secondary surface: tabs, status bar
    "card": "#17243A",         # cards and tab panels
    "console": "#0A1424",      # output console (slightly darker than the card)
    "field": "#0D1830",        # input field background
    "accent": "#22D3EE",       # electric cyan, primary accent
    "accent_2": "#3B82F6",     # blue, secondary accent
    "teal": "#2DD4BF",         # soft teal highlight
    "text": "#F1F5F9",         # main text
    "muted": "#94A3B8",        # secondary text
    "border": "#26364D",       # borders and separators
    "button": "#1B2B45",       # neutral button background
    "button_hover": "#24395A",  # neutral button hover
    "accent_hover": "#67E8F9",  # cyan hover
    "accent_text": "#04212B",  # text on a cyan button
    "scroll": "#4A6488",       # scrollbar thumb
    "scroll_hover": "#5470A0",  # scrollbar thumb on hover
    "success": "#22C55E",
    "warning": "#F59E0B",
    "error": "#EF4444",
    "selection": "#1E3A5F",    # text selection background
}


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
        super().__init__(master, padding=0, style="App.TFrame")
        self._runner = runner or controller.run
        self._async_runner = async_runner or controller.run_async
        self._terminal_finder = terminal_finder or find_terminal

        self._queue: queue.Queue[controller.CommandResult] = queue.Queue()
        self._busy = False

        self.fields: dict[str, tkinter.StringVar] = {}
        self.flags: dict[str, tkinter.BooleanVar] = {}
        self.buttons: dict[str, ttk.Button] = {}

        self._configure_theme()

        self.status_var = tkinter.StringVar(value="ready")
        self._build_layout()
        self.status_var.trace_add("write", self._paint_status)

    # ------------------------------------------------------------------
    # Theme
    # ------------------------------------------------------------------

    def _font(self, size: int, weight: str = "normal") -> tuple[str, int, str]:
        """A font tuple in the platform's default family."""

        return (self._family, size, weight)

    def _configure_theme(self) -> None:
        """Configure fonts and ttk styles once per Tk interpreter.

        ``clam`` is the only built-in theme that lets us colour every widget
        on Linux, so the palette is applied there.  A few maps that ``clam``
        installs itself (notebook tab bevels, the checkbutton indicator and
        the disabled scrollbar) are overridden explicitly, otherwise ttk would
        repaint those parts in the stock light colours.
        """

        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tkinter.TclError:
            pass

        self._family = tkfont.nametofont("TkDefaultFont").actual("family")
        self._mono_family = tkfont.nametofont("TkFixedFont").actual("family")

        # Surfaces ---------------------------------------------------
        style.configure("TFrame", background=THEME["bg"])
        style.configure("App.TFrame", background=THEME["bg"])
        style.configure("Header.TFrame", background=THEME["bg"])
        style.configure("Surface.TFrame", background=THEME["surface"])
        style.configure("Card.TFrame", background=THEME["card"])
        style.configure("Accent.TFrame", background=THEME["accent"])
        style.configure("Rule.TFrame", background=THEME["border"])

        # Labels -----------------------------------------------------
        style.configure(
            "TLabel", background=THEME["bg"], foreground=THEME["text"],
            font=self._font(10),
        )
        style.configure(
            "Muted.TLabel", background=THEME["bg"],
            foreground=THEME["muted"], font=self._font(9),
        )
        style.configure(
            "Title.TLabel", background=THEME["bg"],
            foreground=THEME["text"], font=self._font(20, "bold"),
        )
        style.configure(
            "Card.TLabel", background=THEME["card"],
            foreground=THEME["text"], font=self._font(10),
        )
        style.configure(
            "CardMuted.TLabel", background=THEME["card"],
            foreground=THEME["muted"], font=self._font(9),
        )
        style.configure(
            "CardSection.TLabel", background=THEME["card"],
            foreground=THEME["accent"], font=self._font(9, "bold"),
        )
        style.configure(
            "Status.TLabel", background=THEME["surface"],
            foreground=THEME["muted"], font=self._font(9),
        )
        style.configure(
            "StatusAccent.TLabel", background=THEME["surface"],
            foreground=THEME["accent"], font=self._font(9, "bold"),
        )

        # Buttons ----------------------------------------------------
        style.configure(
            "TButton",
            background=THEME["button"],
            foreground=THEME["text"],
            bordercolor=THEME["border"],
            lightcolor=THEME["button"],
            darkcolor=THEME["button"],
            focuscolor=THEME["accent"],
            relief="flat",
            padding=(16, 8),
            font=self._font(10),
        )
        style.map(
            "TButton",
            background=[
                ("disabled", THEME["surface"]),
                ("pressed", THEME["border"]),
                ("active", THEME["button_hover"]),
            ],
            foreground=[("disabled", THEME["muted"])],
            bordercolor=[("active", THEME["accent"])],
            lightcolor=[("active", THEME["button_hover"])],
            darkcolor=[("active", THEME["button_hover"])],
        )
        style.configure(
            "Accent.TButton",
            background=THEME["accent"],
            foreground=THEME["accent_text"],
            bordercolor=THEME["accent"],
            lightcolor=THEME["accent"],
            darkcolor=THEME["accent"],
            focuscolor=THEME["accent_text"],
            relief="flat",
            padding=(20, 9),
            font=self._font(10, "bold"),
        )
        style.map(
            "Accent.TButton",
            background=[
                ("disabled", THEME["surface"]),
                ("pressed", THEME["teal"]),
                ("active", THEME["accent_hover"]),
            ],
            foreground=[("disabled", THEME["muted"])],
            bordercolor=[
                ("disabled", THEME["border"]),
                ("active", THEME["accent_hover"]),
            ],
            lightcolor=[
                ("disabled", THEME["surface"]),
                ("pressed", THEME["teal"]),
                ("active", THEME["accent_hover"]),
            ],
            darkcolor=[
                ("disabled", THEME["surface"]),
                ("pressed", THEME["teal"]),
                ("active", THEME["accent_hover"]),
            ],
        )
        style.configure(
            "Browse.TButton",
            background=THEME["surface"],
            foreground=THEME["muted"],
            bordercolor=THEME["border"],
            lightcolor=THEME["surface"],
            darkcolor=THEME["surface"],
            focuscolor=THEME["accent"],
            relief="flat",
            padding=(12, 5),
            font=self._font(9),
        )
        style.map(
            "Browse.TButton",
            background=[("active", THEME["button_hover"])],
            foreground=[("active", THEME["accent"])],
            bordercolor=[("active", THEME["accent"])],
            lightcolor=[("active", THEME["button_hover"])],
            darkcolor=[("active", THEME["button_hover"])],
        )
        style.configure(
            "Ghost.TButton",
            background=THEME["card"],
            foreground=THEME["accent"],
            bordercolor=THEME["border"],
            lightcolor=THEME["card"],
            darkcolor=THEME["card"],
            focuscolor=THEME["accent"],
            relief="flat",
            padding=(16, 8),
            font=self._font(10),
        )
        style.map(
            "Ghost.TButton",
            background=[("active", THEME["button_hover"])],
            foreground=[("active", THEME["accent_hover"])],
            bordercolor=[("active", THEME["accent"])],
            lightcolor=[("active", THEME["button_hover"])],
            darkcolor=[("active", THEME["button_hover"])],
        )

        # Notebook ---------------------------------------------------
        style.configure(
            "TNotebook",
            background=THEME["bg"],
            bordercolor=THEME["border"],
            lightcolor=THEME["border"],
            darkcolor=THEME["border"],
            borderwidth=0,
            tabmargins=(16, 10, 16, 0),
        )
        style.configure(
            "TNotebook.Tab",
            background=THEME["bg"],
            foreground=THEME["muted"],
            bordercolor=THEME["border"],
            lightcolor=THEME["border"],
            darkcolor=THEME["border"],
            padding=(18, 9),
            font=self._font(10),
        )
        style.map(
            "TNotebook.Tab",
            background=[
                ("selected", THEME["card"]),
                ("active", THEME["button_hover"]),
            ],
            foreground=[
                ("selected", THEME["accent"]),
                ("active", THEME["text"]),
            ],
            # clam maps these bevel colours itself, so they have to be
            # overridden per state or the tabs keep their light grey edges.
            lightcolor=[
                ("selected", THEME["border"]),
                ("!selected", THEME["border"]),
            ],
            darkcolor=[
                ("selected", THEME["border"]),
                ("!selected", THEME["border"]),
            ],
            bordercolor=[
                ("selected", THEME["border"]),
                ("!selected", THEME["border"]),
            ],
            padding=[
                ("selected", (18, 9)),
                ("!selected", (18, 9)),
            ],
        )

        # Inputs -----------------------------------------------------
        style.configure(
            "TCheckbutton",
            background=THEME["card"],
            foreground=THEME["text"],
            indicatorbackground=THEME["field"],
            indicatorforeground=THEME["accent"],
            upperbordercolor=THEME["border"],
            lowerbordercolor=THEME["border"],
            focuscolor=THEME["card"],
            indicatorsize=12,
            indicatormargin=(1, 1, 7, 1),
            font=self._font(10),
        )
        style.map(
            "TCheckbutton",
            background=[("active", THEME["card"])],
            foreground=[("active", THEME["accent"])],
            indicatorbackground=[
                ("selected", THEME["accent"]),
                ("!selected", THEME["field"]),
            ],
            indicatorforeground=[
                ("selected", THEME["accent_text"]),
                ("!selected", THEME["field"]),
            ],
        )

        # Status widgets ---------------------------------------------
        style.configure(
            "Accent.Horizontal.TProgressbar",
            troughcolor=THEME["surface"],
            background=THEME["accent"],
            bordercolor=THEME["surface"],
            lightcolor=THEME["accent"],
            darkcolor=THEME["teal"],
        )
        # An arrowless scrollbar: clam's stock one is a light 3D widget and
        # its disabled state ignores the palette entirely.
        try:
            style.layout(
                "Vertical.TScrollbar",
                [
                    (
                        "Vertical.Scrollbar.trough",
                        {
                            "sticky": "ns",
                            "children": [
                                (
                                    "Vertical.Scrollbar.thumb",
                                    {"expand": "1", "sticky": "nswe"},
                                )
                            ],
                        },
                    )
                ],
            )
        except tkinter.TclError:
            # A themed Tk without the clam elements keeps its stock layout;
            # the colour options below are still valid.
            pass
        style.configure(
            "Vertical.TScrollbar",
            background=THEME["scroll"],
            troughcolor=THEME["console"],
            bordercolor=THEME["console"],
            arrowcolor=THEME["muted"],
            lightcolor=THEME["scroll"],
            darkcolor=THEME["scroll"],
            gripcount=0,
        )
        style.map(
            "Vertical.TScrollbar",
            background=[
                ("disabled", THEME["button"]),
                ("pressed", THEME["accent"]),
                ("active", THEME["scroll_hover"]),
            ],
            lightcolor=[
                ("disabled", THEME["button"]),
                ("pressed", THEME["accent"]),
                ("active", THEME["scroll_hover"]),
            ],
            darkcolor=[
                ("disabled", THEME["button"]),
                ("pressed", THEME["accent"]),
                ("active", THEME["scroll_hover"]),
            ],
        )
        style.configure("TSeparator", background=THEME["border"])
        style.configure("Card.TSeparator", background=THEME["border"])

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def _build_layout(self) -> None:
        header = ttk.Frame(self, style="Header.TFrame", padding=(24, 14, 24, 10))
        header.grid(row=0, column=0, sticky="ew")
        brand = ttk.Frame(header, style="Header.TFrame")
        brand.grid(row=0, column=0, rowspan=2, sticky="w")
        ttk.Frame(brand, style="Accent.TFrame", width=4).grid(
            row=0, column=0, rowspan=2, sticky="ns", padx=(0, 12)
        )
        ttk.Label(brand, text="cse242crypto", style="Title.TLabel").grid(
            row=0, column=1, sticky="w"
        )
        ttk.Label(
            brand,
            text="Secure file encryption, integrity and signatures",
            style="Muted.TLabel",
        ).grid(row=1, column=1, sticky="w", pady=(2, 0))

        accent_line = ttk.Frame(self, style="Accent.TFrame", height=2)
        accent_line.grid(row=1, column=0, sticky="ew")

        self.notebook = ttk.Notebook(self)
        self.notebook.grid(row=2, column=0, sticky="nsew", padx=20, pady=(10, 0))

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
            panel = ttk.Frame(
                self.notebook, style="Card.TFrame", padding=(20, 12, 20, 14)
            )
            self.notebook.add(panel, text=title)
            heading = ttk.Frame(panel, style="Card.TFrame")
            heading.grid(row=0, column=0, sticky="ew")
            ttk.Frame(heading, style="Accent.TFrame", width=3).grid(
                row=0, column=0, sticky="ns", padx=(0, 8)
            )
            ttk.Label(
                heading, text=title.upper(), style="CardSection.TLabel"
            ).grid(row=0, column=1, sticky="w")
            ttk.Separator(panel, orient="horizontal", style="Card.TSeparator").grid(
                row=1, column=0, sticky="ew", pady=(6, 10)
            )
            content = ttk.Frame(panel, style="Card.TFrame")
            content.grid(row=2, column=0, sticky="nsew")
            panel.columnconfigure(0, weight=1)
            panel.rowconfigure(2, weight=1)
            builder(content)

        output_frame = ttk.Frame(
            self, style="Card.TFrame", padding=(20, 12, 20, 12)
        )
        output_frame.grid(row=3, column=0, sticky="nsew", padx=20, pady=(10, 0))
        output_heading = ttk.Frame(output_frame, style="Card.TFrame")
        output_heading.grid(row=0, column=0, columnspan=2, sticky="ew")
        ttk.Frame(output_heading, style="Accent.TFrame", width=3).grid(
            row=0, column=0, sticky="ns", padx=(0, 8)
        )
        ttk.Label(
            output_heading, text="OUTPUT", style="CardSection.TLabel"
        ).grid(row=0, column=1, sticky="w")
        ttk.Label(
            output_heading, text="READ ONLY", style="CardMuted.TLabel"
        ).grid(row=0, column=2, sticky="e")
        output_heading.columnconfigure(2, weight=1)
        self.output = tkinter.Text(
            output_frame,
            height=9,
            wrap="word",
            state="disabled",
            background=THEME["console"],
            foreground=THEME["text"],
            insertbackground=THEME["accent"],
            selectbackground=THEME["selection"],
            selectforeground=THEME["text"],
            highlightthickness=1,
            highlightbackground=THEME["border"],
            highlightcolor=THEME["accent"],
            borderwidth=0,
            padx=12,
            pady=10,
            font=(self._mono_family, 9),
        )
        scroll = ttk.Scrollbar(
            output_frame,
            orient="vertical",
            command=self.output.yview,
            style="Vertical.TScrollbar",
        )
        self.output.configure(yscrollcommand=scroll.set)
        self.output.grid(row=1, column=0, sticky="nsew", pady=(10, 0))
        scroll.grid(row=1, column=1, sticky="ns", pady=(10, 0), padx=(8, 0))
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(1, weight=1)

        rule = ttk.Frame(self, style="Rule.TFrame", height=1)
        rule.grid(row=4, column=0, sticky="ew", pady=(10, 0))

        status_row = ttk.Frame(self, style="Surface.TFrame", padding=(20, 7))
        status_row.grid(row=5, column=0, sticky="ew")
        self.status_dot = tkinter.Label(
            status_row,
            text="●",
            background=THEME["surface"],
            foreground=THEME["muted"],
            font=self._font(9),
            anchor="w",
        )
        self.status_dot.grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.status_label = tkinter.Label(
            status_row,
            textvariable=self.status_var,
            background=THEME["surface"],
            foreground=THEME["muted"],
            font=self._font(9),
            anchor="w",
        )
        self.status_label.grid(row=0, column=1, sticky="w")
        self.busy = ttk.Progressbar(
            status_row,
            mode="indeterminate",
            length=110,
            style="Accent.Horizontal.TProgressbar",
        )
        self.busy.grid(row=0, column=2, sticky="w", padx=(16, 0))
        self.busy.grid_remove()
        self.busy_label = ttk.Label(status_row, text="", style="StatusAccent.TLabel")
        self.busy_label.grid(row=0, column=3, sticky="w", padx=(10, 0))
        ttk.Label(
            status_row, text="AES-128 · HMAC-SHA256 · RSA-2048",
            style="Status.TLabel",
        ).grid(row=0, column=4, sticky="e")
        status_row.columnconfigure(4, weight=1)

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
        ttk.Label(parent, text=label, style="Card.TLabel").grid(
            row=row, column=0, sticky="w", pady=4
        )
        entry = tkinter.Entry(
            parent,
            textvariable=variable,
            width=46,
            background=THEME["field"],
            foreground=THEME["text"],
            insertbackground=THEME["accent"],
            selectbackground=THEME["selection"],
            selectforeground=THEME["text"],
            highlightthickness=1,
            highlightbackground=THEME["border"],
            highlightcolor=THEME["accent"],
            relief="flat",
            borderwidth=0,
            font=self._font(10),
        )
        entry.grid(
            row=row, column=1, sticky="ew", padx=(10, 10), pady=4, ipady=4
        )
        ttk.Button(
            parent,
            text="Browse…",
            style="Browse.TButton",
            cursor="hand2",
            command=lambda: self._browse(variable, kind),
        ).grid(row=row, column=2, sticky="w", pady=4)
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
        ttk.Checkbutton(
            parent, text=text, variable=variable, cursor="hand2"
        ).grid(row=row, column=0, columnspan=3, sticky="w", pady=(8, 4))
        return variable

    def _action_button(
        self, parent: ttk.Frame, row: int, name: str, text: str, handler
    ) -> ttk.Button:
        button = ttk.Button(
            parent,
            text=text,
            style="Accent.TButton",
            cursor="hand2",
            command=handler,
        )
        button.grid(row=row, column=0, columnspan=2, sticky="w", pady=(12, 2))
        self.buttons[name] = button
        return button

    # -- tabs ----------------------------------------------------------

    def _build_keys_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)
        self._path_row(parent, 0, "Keys directory:", "keygen_out", kind="dir")
        ttk.Label(parent, text="RSA size (bits):", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=4
        )
        bits = tkinter.StringVar(value="2048")
        self.fields["keygen_bits"] = bits
        bits_entry = tkinter.Entry(
            parent,
            textvariable=bits,
            width=10,
            background=THEME["field"],
            foreground=THEME["text"],
            insertbackground=THEME["accent"],
            selectbackground=THEME["selection"],
            selectforeground=THEME["text"],
            highlightthickness=1,
            highlightbackground=THEME["border"],
            highlightcolor=THEME["accent"],
            relief="flat",
            borderwidth=0,
            font=self._font(10),
        )
        bits_entry.grid(
            row=1, column=1, sticky="w", padx=(10, 0), pady=4, ipady=4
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
            style="CardMuted.TLabel",
            wraplength=520,
            justify="left",
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(6, 0))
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
            style="CardMuted.TLabel",
            justify="left",
        ).grid(row=6, column=0, columnspan=3, sticky="w", pady=(6, 0))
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
            style="CardMuted.TLabel",
            wraplength=520,
            justify="left",
        ).grid(row=6, column=0, columnspan=3, sticky="w", pady=(6, 0))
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
            style="CardMuted.TLabel",
            justify="left",
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self._action_button(parent, 4, "all", "Run all", self._on_all)

    def _build_cli_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        ttk.Label(
            parent,
            text="Type the arguments after `python -m cse242crypto`:",
            style="Card.TLabel",
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        command = tkinter.StringVar()
        self.fields["cli_command"] = command
        entry = tkinter.Entry(
            parent,
            textvariable=command,
            width=60,
            background=THEME["field"],
            foreground=THEME["text"],
            insertbackground=THEME["accent"],
            selectbackground=THEME["selection"],
            selectforeground=THEME["text"],
            highlightthickness=1,
            highlightbackground=THEME["border"],
            highlightcolor=THEME["accent"],
            relief="flat",
            borderwidth=0,
            font=(self._mono_family, 10),
        )
        entry.grid(row=1, column=0, sticky="ew", ipady=6)
        entry.bind("<Return>", lambda event: self._on_cli())
        ttk.Label(
            parent,
            text="Example: hash README.md",
            style="CardMuted.TLabel",
        ).grid(row=2, column=0, sticky="w", pady=(6, 0))
        self._action_button(parent, 3, "cli", "Run command", self._on_cli)
        interactive = ttk.Button(
            parent,
            text="Open interactive mode in a terminal",
            style="Ghost.TButton",
            cursor="hand2",
            command=self._on_interactive,
        )
        interactive.grid(row=4, column=0, sticky="w", pady=(6, 0))
        self.buttons["interactive"] = interactive
        ttk.Label(
            parent,
            text=(
                "Interactive mode asks for a file name and needs a real "
                "terminal, so it opens in a separate window."
            ),
            style="CardMuted.TLabel",
            wraplength=520,
            justify="left",
        ).grid(row=5, column=0, sticky="w", pady=(8, 0))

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

    def _paint_status(self, *_args: object) -> None:
        """Colour the status text; presentation only, the text is unchanged."""

        label = getattr(self, "status_label", None)
        dot = getattr(self, "status_dot", None)
        if label is None:  # the trace can fire before the status bar exists
            return
        text = self.status_var.get()
        if text.startswith(("failed", "invalid")):
            colour = THEME["error"]
        elif text == "done":
            colour = THEME["success"]
        elif text.startswith("working"):
            colour = THEME["accent"]
        else:
            colour = THEME["muted"]
        label.configure(foreground=colour)
        if dot is not None:
            dot.configure(foreground=colour)

    def output_text(self) -> str:
        """Return the contents of the output pane (for tests)."""

        return self.output.get("1.0", "end-1c")


def main() -> int:
    """Open the window and run the Tk main loop."""

    root = tkinter.Tk()
    root.title("cse242crypto · Secure File Tool")
    root.configure(background=THEME["bg"])
    app = App(root)
    app.pack(fill="both", expand=True)
    root.update_idletasks()
    # Keep the window tall enough for the busiest tab; otherwise the
    # notebook clips that tab's action button on a small screen.
    root.minsize(max(900, root.winfo_reqwidth()), root.winfo_reqheight())
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
