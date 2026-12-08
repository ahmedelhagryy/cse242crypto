"""AST-based rule checker for the ``cse242crypto`` library.

This helper lives under ``tests/`` so it can use ``ast`` freely: the shipped
library is not allowed to import any reference or cryptographic library.  The
checker is deliberately dependency-free and is unit-tested with synthetic
snippets in ``tests/test_rules.py``.

Enforced rules (AGENTS.md section 1):

* no imports of hashlib, hmac, cryptography, Crypto, random, math, sympy or
  gmpy2;
* no reference to the built-in ``pow`` (calls, aliases or values);
* no ``math.gcd``;
* no literal 256-entry list/tuple/bytes table in ``aes.py`` or ``gf256.py``.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

FORBIDDEN_MODULES = frozenset(
    {"hashlib", "hmac", "cryptography", "Crypto", "random", "math", "sympy", "gmpy2"}
)
FORBIDDEN_FUNCTIONS = frozenset({"pow", "builtins.pow", "math.gcd"})
TABLE_FILES = frozenset({"aes.py", "gf256.py"})
TABLE_LENGTH = 256


@dataclass(frozen=True)
class Violation:
    """A single rule violation found in a source file."""

    filename: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.filename}:{self.line}: {self.message}"


def _root(module: str) -> str:
    """Return the first component of a dotted module name."""

    return module.split(".", 1)[0]


def _collect_imports(tree: ast.AST) -> dict[str, str]:
    """Map local import names to their fully-qualified targets.

    The mapping is collected in a separate pass so that a reference is resolved
    correctly even if it appears before the import statement in the source.
    """

    imports: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = alias.name
                else:
                    root = _root(alias.name)
                    imports[root] = root
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                imports[local_name] = (
                    f"{module}.{alias.name}" if module else alias.name
                )

    return imports


def _dotted_name(node: ast.AST) -> str:
    """Return ``a.b.c`` for a chained attribute/name expression, else ``""``."""

    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


class _RuleVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, imports: dict[str, str]) -> None:
        self.filename = filename
        self.imports = imports
        self.violations: set[Violation] = set()

    def _add(self, line: int, message: str) -> None:
        self.violations.add(Violation(self.filename, line, message))

    def _resolve_name(self, name: str) -> str:
        # ``pow`` is always the forbidden built-in, even if a local alias exists.
        if name == "pow":
            return "builtins.pow"
        if name == "__import__":
            return "builtins.__import__"
        return self.imports.get(name, name)

    def _resolve_dotted(self, dotted: str) -> str:
        if not dotted:
            return ""
        head, *tail = dotted.split(".")
        if head in self.imports:
            base = self.imports[head]
            return ".".join([base, *tail]) if tail else base
        return dotted

    def _is_table_file(self) -> bool:
        return Path(self.filename).name in TABLE_FILES

    def _flag_forbidden_function(self, line: int, resolved: str) -> None:
        if resolved in FORBIDDEN_FUNCTIONS:
            self._add(line, f"forbidden use of {resolved!r}")

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if _root(alias.name) in FORBIDDEN_MODULES:
                self._add(node.lineno, f"forbidden import {alias.name!r}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        # Relative imports refer to modules inside this package; they cannot be
        # the forbidden standard-library or third-party modules.
        if node.level == 0 and node.module:
            if _root(node.module) in FORBIDDEN_MODULES:
                self._add(node.lineno, f"forbidden import from {node.module!r}")
        self.generic_visit(node)

    # -- names and attributes -------------------------------------------
    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._flag_forbidden_function(node.lineno, self._resolve_name(node.id))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        resolved = self._resolve_dotted(_dotted_name(node))
        self._flag_forbidden_function(node.lineno, resolved)
        self.generic_visit(node)

    # -- dynamic imports -------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        function_name = _dotted_name(node.func)
        if isinstance(node.func, ast.Name):
            resolved_function = self._resolve_name(function_name)
        else:
            resolved_function = self._resolve_dotted(function_name)

        if resolved_function in {
            "builtins.__import__",
            "importlib.__import__",
            "importlib.import_module",
        }:
            argument: ast.AST | None = None
            if node.args:
                argument = node.args[0]
            else:
                for keyword in node.keywords:
                    if keyword.arg in {"name", None}:
                        argument = keyword.value
                        break
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                if _root(argument.value) in FORBIDDEN_MODULES:
                    self._add(
                        node.lineno,
                        f"forbidden dynamic import {argument.value!r}",
                    )

        self.generic_visit(node)

    # -- literal 256-entry tables ---------------------------------------
    def _check_table_length(self, node: ast.AST, length: int, kind: str) -> None:
        if self._is_table_file() and length == TABLE_LENGTH:
            self._add(
                getattr(node, "lineno", 0),
                f"literal {TABLE_LENGTH}-entry {kind} table is forbidden "
                f"in {Path(self.filename).name}",
            )

    def visit_List(self, node: ast.List) -> None:
        self._check_table_length(node, len(node.elts), "list")
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        self._check_table_length(node, len(node.elts), "tuple")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if (
            self._is_table_file()
            and isinstance(node.value, bytes)
            and len(node.value) == TABLE_LENGTH
        ):
            self._add(
                node.lineno,
                f"literal {TABLE_LENGTH}-entry bytes table is forbidden "
                f"in {Path(self.filename).name}",
            )
        self.generic_visit(node)


def find_violations(source: str, filename: str = "<memory>") -> list[Violation]:
    """Return all rule violations in *source*."""

    tree = ast.parse(source, filename=filename)
    imports = _collect_imports(tree)
    visitor = _RuleVisitor(filename, imports)
    visitor.visit(tree)
    return sorted(
        visitor.violations,
        key=lambda violation: (violation.line, violation.message),
    )


def scan_package(package_dir: Path) -> list[Violation]:
    """Scan every ``*.py`` file below *package_dir* and return violations."""

    violations: list[Violation] = []
    for path in sorted(package_dir.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        violations.extend(find_violations(source, str(path)))
    return sorted(
        violations,
        key=lambda violation: (violation.filename, violation.line, violation.message),
    )
