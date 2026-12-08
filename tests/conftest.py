"""Shared pytest fixtures.

Only test infrastructure belongs here; cryptographic reference libraries are
allowed in tests but never in the ``cse242crypto`` package.
"""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def project_root() -> Path:
    """Absolute path to the repository root."""

    return Path(__file__).resolve().parents[1]
