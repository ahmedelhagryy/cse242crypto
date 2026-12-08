"""Tests for the AST rule checker (AGENTS.md section 1 and P1 hardening).

The project forbids, inside ``cse242crypto/``:

* imports of reference, reflection, process and numeric-helper modules;
* the built-in ``pow`` in any form, ``__pow__`` attribute access, and
  ``math.gcd``;
* ``eval``, ``exec`` and ``compile``;
* dynamic imports whose module argument is not a plain string constant;
* lookups of forbidden builtins through ``getattr``, subscripts or
  ``builtins.__dict__``;
* literal 256-entry tables (including nested lists/tuples, ``+``
  concatenations, dict values, and disguised bytes objects) in any module.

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


ADDITIONAL_FORBIDDEN_MODULES = (
    "Cryptodome",
    "_hashlib",
    "_sha256",
    "_md5",
    "_blake2",
    "_random",
    "ssl",
    "nacl",
    "rsa",
    "ecdsa",
    "pyaes",
    "passlib",
    "ctypes",
    "subprocess",
    "decimal",
    "numpy",
    "cmath",
    "fractions",
    "operator",
)


@pytest.mark.parametrize("module", ADDITIONAL_FORBIDDEN_MODULES)
def test_additional_forbidden_module_roots_are_flagged(module: str) -> None:
    _assert_flags(f"import {module}")


@pytest.mark.parametrize(
    "source",
    [
        "from Cryptodome.Cipher import AES",
        "from _hashlib import openssl_sha256",
        "from rsa import sign",
        "from operator import pow as p",
    ],
)
def test_additional_forbidden_from_imports_are_flagged(source: str) -> None:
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
        "result = int.__pow__(a, e, m)",
        "result = a.__pow__(e, m)",
        "f = int.__pow__",
    ],
)
def test_dunder_pow_attribute_is_flagged(source: str) -> None:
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
        "result = eval('1 + 1')",
        "result = exec('x = 1')",
        "result = compile('1', '<x>', 'eval')",
        "import builtins as b\nresult = b.eval('1 + 1')",
        "from builtins import compile as c\nresult = c('1', '<x>', 'eval')",
        "f = eval",
    ],
)
def test_eval_exec_compile_are_flagged(source: str) -> None:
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
def test_constant_forbidden_dynamic_imports_are_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        "module = __import__(name)",
        "module = __import__()",
        "import importlib\nmodule = importlib.import_module(name)",
        "import importlib\nmodule = importlib.import_module()",
        "from importlib import import_module as load\nmodule = load(name)",
        "import builtins\nmodule = builtins.__import__(name)",
    ],
)
def test_nonconstant_dynamic_imports_are_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        'module = __import__("os")',
        'import importlib\nmodule = importlib.import_module("os")',
        'import importlib\nmodule = importlib.import_module(name="os")',
    ],
)
def test_constant_allowed_dynamic_imports_are_not_flagged(source: str) -> None:
    assert find_violations(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "import builtins\nx = getattr(builtins, 'pow')",
        "x = getattr(__builtins__, 'eval')",
        "x = __builtins__['pow']",
        "import builtins\nx = vars(builtins)['exec']",
        "import builtins\nx = builtins.__dict__['compile']",
        "import builtins as b\nx = getattr(b, '__import__')",
        "x = __builtins__.__dict__['pow']",
        "x = vars(__builtins__)['eval']",
        "x = __builtins__['__import__']",
    ],
)
def test_forbidden_builtins_lookups_are_flagged(source: str) -> None:
    _assert_flags(source)


@pytest.mark.parametrize(
    "source",
    [
        "import builtins\nx = getattr(builtins, 'len')",
        "import builtins\nx = getattr(builtins, 'gcd')",
        "x = __builtins__['len']",
        "x = getattr(obj, 'pow')",
        "x = vars(obj)['pow']",
        "x = obj.__dict__['pow']",
    ],
)
def test_allowed_builtins_lookups_are_not_flagged(source: str) -> None:
    assert find_violations(source) == []


LIST_256_BODY = "[" + ", ".join(str(index) for index in range(256)) + "]"
LIST_256 = "TABLE = " + LIST_256_BODY
TUPLE_256 = "TABLE = (" + ", ".join(str(index) for index in range(256)) + ",)"
BYTES_256 = "TABLE = " + repr(bytes(range(256)))
LIST_255 = "TABLE = [" + ", ".join(str(index) for index in range(255)) + "]"

NESTED_16X16 = (
    "TABLE = ["
    + ", ".join(
        "["
        + ", ".join(str((row * 16 + column) % 256) for column in range(16))
        + "]"
        for row in range(16)
    )
    + "]"
)
NESTED_4X64 = (
    "TABLE = ["
    + ", ".join(
        "["
        + ", ".join(str((row * 64 + column) % 256) for column in range(64))
        + "]"
        for row in range(4)
    )
    + "]"
)
NESTED_255 = (
    "TABLE = ["
    + ", ".join(
        "["
        + ", ".join(str((row * 17 + column) % 255) for column in range(17))
        + "]"
        for row in range(15)
    )
    + "]"
)
DICT_256 = "TABLE = {" + ", ".join(f"{index}: {index}" for index in range(256)) + "}"
DICT_255 = "TABLE = {" + ", ".join(f"{index}: {index}" for index in range(255)) + "}"
DICT_NESTED_256 = 'TABLE = {"sbox": ' + LIST_256_BODY + "}"
LEFT_128 = "[" + ", ".join(str(index) for index in range(128)) + "]"
RIGHT_128 = "[" + ", ".join(str(128 + index) for index in range(128)) + "]"
CONCAT_256 = f"TABLE = {LEFT_128} + {RIGHT_128}"
HEX_256 = "00" * 256
HEX_255 = "00" * 255
BYTES_FROMHEX_256 = f'TABLE = bytes.fromhex("{HEX_256}")'
BYTES_FROMHEX_255 = f'TABLE = bytes.fromhex("{HEX_255}")'
BYTES_COMP_256 = "TABLE = bytes(gf_inv(index) for index in range(256))"
BYTES_COMP_255 = "TABLE = bytes(gf_inv(index) for index in range(255))"
BYTES_LISTCOMP_256 = "TABLE = bytes([gf_inv(index) for index in range(256)])"


@pytest.mark.parametrize(
    "source",
    [LIST_256, TUPLE_256, BYTES_256],
    ids=["list", "tuple", "bytes"],
)
@pytest.mark.parametrize(
    "filename",
    ["aes.py", "gf256.py", "sbox.py", "tables.py", "numtheory.py"],
)
def test_literal_256_entry_tables_are_flagged(source: str, filename: str) -> None:
    _assert_flags(source, filename)


@pytest.mark.parametrize("source", [NESTED_16X16, NESTED_4X64], ids=["16x16", "4x64"])
def test_nested_256_leaf_tables_are_flagged(source: str) -> None:
    _assert_flags(source, "sbox.py")


def test_255_leaf_nested_table_is_not_flagged() -> None:
    assert find_violations(NESTED_255, "sbox.py") == []


def test_dict_with_256_values_is_flagged() -> None:
    _assert_flags(DICT_256, "tables.py")


def test_dict_value_containing_256_leaf_table_is_flagged() -> None:
    _assert_flags(DICT_NESTED_256, "tables.py")


def test_dict_with_255_values_is_not_flagged() -> None:
    assert find_violations(DICT_255, "tables.py") == []


def test_list_concatenation_totaling_256_is_flagged() -> None:
    _assert_flags(CONCAT_256, "sbox.py")


def test_bytes_fromhex_256_is_flagged() -> None:
    _assert_flags(BYTES_FROMHEX_256, "sbox.py")


def test_bytes_fromhex_255_is_not_flagged() -> None:
    assert find_violations(BYTES_FROMHEX_255, "sbox.py") == []


@pytest.mark.parametrize(
    "source",
    [BYTES_COMP_256, BYTES_LISTCOMP_256],
    ids=["generator", "list-comprehension"],
)
def test_bytes_comprehension_256_is_flagged(source: str) -> None:
    _assert_flags(source, "sbox.py")


def test_bytes_comprehension_255_is_not_flagged() -> None:
    assert find_violations(BYTES_COMP_255, "sbox.py") == []


def test_255_entry_literal_is_not_flagged() -> None:
    assert find_violations(LIST_255, "sbox.py") == []


def test_computed_256_entry_table_is_allowed() -> None:
    source = "TABLE = [gf_inv(index) for index in range(256)]"
    assert find_violations(source, "aes.py") == []


def test_bytes_range_256_is_allowed() -> None:
    source = "TABLE = bytes(range(256))"
    assert find_violations(source, "gf256.py") == []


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
