"""``python -m gui`` — start the optional desktop GUI."""

from __future__ import annotations

import sys

from .app import main

if __name__ == "__main__":
    sys.exit(main())
