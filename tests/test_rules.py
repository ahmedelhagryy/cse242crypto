"""Tests for the AST rule checker (AGENTS.md section 1).

The project forbids, inside ``cse242crypto/``:

* imports of hashlib, hmac, cryptography, Crypto, random, math, sympy, gmpy2;
* the built-in ``pow`` in any form, including aliases;
* ``math.gcd``;
* a literal 256-entry list/tuple/bytes table in ``aes.py`` or ``gf256.py``.

The checker itself must be trusted, so it is tested against synthetic snippets
before it is pointed at the real package.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from rules_checker import Violation, find_violations, scan_package


def _messages(violations: list[Violation]) -> str:
    return "\n".join(str(violation) for violation in violations)


def _assert_flags(source: str, filename: str = "probe.py") -> list[Violation]:
    violations = find_violations(source, filename)
    assert violations, f"expected at least one violation for:\n{source}"
    return violations


@pytest.mark.parametrize(
    "source",
    [
        "import hashlib",
        "import hmac",
        "import cryptography",
        "from cryptography.hazmat.primitives import hashes",
        "from Crypto.Cipher import AES",
        "import Crypto",
        "import random",
        "from random import randrange",
        "import math",
        "from math import gcd",
        "import sympy",
        "import gmpy2",
        "import math as m",
        "from hashlib import sha256 as sha",
        "import os, hashlib",
    ],
)
def test_forbidden_imports_are_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        "import secrets",
        "import os",
        "import os.path",
        "from os import urandom",
        "import struct",
        "import argparse",
        "import sys",
        "import typing",
        "from __future__ import annotations",
        "from .gf256 import gf_mul",
        "from . import aes",
        "import cse242crypto",
    ],
)
def test_allowed_imports_are_not_flagged(source: str) -> None:
    assert find_violations(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "result = pow(base, exp, mod)",
        "result = pow(base, exp)",
        "result = pow(base, -1, mod)",
        "from builtins import pow as p\nresult = p(base, exp, mod)",
        "import builtins as b\nresult = b.pow(base, exp, mod)",
        "f = pow",
    ],
)
def test_pow_forms_are_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        "import math\nresult = math.gcd(a, b)",
        "import math as m\nresult = m.gcd(a, b)",
        "from math import gcd as g\nresult = g(a, b)",
        "from math import gcd\nresult = gcd(a, b)",
    ],
)
def test_math_gcd_forms_are_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        "import random\nx = random.randrange(10)",
        "from random import randint\nx = randint(1, 10)",
    ],
)
def test_random_usage_is_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        'module = __import__("hashlib")',
        'import importlib\nmodule = importlib.import_module("hashlib")',
        'import importlib\nmodule = importlib.__import__("hashlib")',
        'import builtins\nmodule = builtins.__import__("hashlib")',
        'from importlib import import_module as load\nmodule = load("Crypto.Cipher.AES")',
    ],
)
def test_dynamic_forbidden_imports_are_flagged(source: str) -> None:
    _assert_flags(source)


LIST_256 = "TABLE = [" + ", ".join(str(index) for index in range(256)) + "]"
TUPLE_256 = "TABLE = (" + ", ".join(str(index) for index in range(256)) + ",)"
BYTES_256 = "TABLE = " + repr(bytes(range(256)))
LIST_255 = "TABLE = [" + ", ".join(str(index) for index in range(255)) + "]"


@pytest.mark.parametrize(
    "source",
    [LIST_256, TUPLE_256, BYTES_256],
    ids=["list", "tuple", "bytes"],
)
@pytest.mark.parametrize("filename", ["aes.py", "gf256.py"])
def test_literal_256_entry_tables_are_flagged(source: str, filename: str) -> None:
    _assert_flags(source, filename)


def test_255_entry_literal_is_not_flagged() -> None:
    assert find_violations(LIST_255, "aes.py") == []


def test_computed_256_entry_table_is_allowed() -> None:
    source = "TABLE = [gf_inv(index) for index in range(256)]"
    assert find_violations(source, "aes.py") == []


def test_bytes_range_256_is_allowed() -> None:
    source = "TABLE = bytes(range(256))"
    assert find_violations(source, "gf256.py") == []


def test_literal_256_entry_table_outside_table_files_is_allowed() -> None:
    assert find_violations(LIST_256, "helpers.py") == []


def test_scan_package_reports_filename_and_line(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.py"
    bad_file.write_text("x = 1\nimport hashlib\n", encoding="utf-8")

    violations = scan_package(tmp_path)

    assert violations, "scan_package must report a forbidden import"
    assert any(
        violation.filename.endswith("bad.py") and violation.line == 2
        for violation in violations
    ), _messages(violations)


def test_library_has_no_rule_violations(project_root: Path) -> None:
    violations = scan_package(project_root / "cse242crypto")
    assert violations == [], _messages(violations)
