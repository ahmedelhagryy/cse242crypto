"""``python -m gui`` — start the optional desktop GUI.

The absolute import is deliberate: PyInstaller executes this file as a
top-level ``__main__`` module, where a relative import has no parent package.
``python -m gui`` resolves ``gui.app`` from the repository root in exactly the
same way.
"""

from __future__ import annotations

import sys

from gui.app import main

if __name__ == "__main__":
    sys.exit(main())
