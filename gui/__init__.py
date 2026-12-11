"""Optional desktop GUI for the ``cse242crypto`` file tool.

The GUI is a thin tkinter front end: :mod:`gui.controller` builds the same
argument lists that ``python -m cse242crypto`` accepts and runs them through
``cse242crypto.__main__.main``, and :mod:`gui.app` only draws widgets and
displays the returned text.  No cryptography is implemented here, and no key
material is ever formatted for display.

Run it with ``python -m gui`` from the repository root.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
