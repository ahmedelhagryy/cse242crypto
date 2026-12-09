"""Entry point for ``python -m cse242crypto``."""

from __future__ import annotations

import sys

from .filetool import main

if __name__ == "__main__":
    sys.exit(main())
