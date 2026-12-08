"""AST-based rule checker for the ``cse242crypto`` library.

This helper lives under ``tests/`` so it can use ``ast`` freely: the shipped
library is not allowed to import any reference or cryptographic library.  The
checker is deliberately dependency-free and is unit-tested with synthetic
snippets in ``tests/test_rules.py``.

Enforced rules (AGENTS.md section 1):

* no imports of reference, reflection, process or numeric-helper modules;
* no reference to the built-in ``pow`` (calls, aliases, values), no
  ``__pow__`` attribute access, and no ``math.gcd``;
* no ``eval``, ``exec`` or ``compile``;
* dynamic imports must use a plain string literal module name, and that module
  must not be forbidden;
* forbidden builtins may not be looked up through ``getattr``, subscripts,
  ``vars`` or ``builtins.__dict__``;
* no literal 256-entry table (flat, nested, concatenated, stored as dict
  values, or disguised with ``bytes.fromhex`` / ``bytes(comprehension)``) in
  any module of the package.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

FORBIDDEN_MODULES = frozenset(
    {
        # Reference crypto / hashing / randomness libraries.
        "hashlib",
        "hmac",
        "cryptography",
        "Cryptodome",
        "Crypto",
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
        # Process, reflection and numeric helpers that could smuggle in
        # reference behaviour or hide arithmetic.
        "ctypes",
        "subprocess",
        "decimal",
        "numpy",
        "cmath",
        "fractions",
        "operator",
        "random",
        "math",
        "sympy",
        "gmpy2",
    }
)

# Builtins that this project forbids.  ``__import__`` is included because it
# is the dynamic-import escape hatch, even though a constant, allowed module
# name is acceptable when it is called directly.
FORBIDDEN_BUILTIN_NAMES = frozenset({"pow", "eval", "exec", "compile", "__import__"})

FORBIDDEN_FUNCTIONS = frozenset(
    {
        "pow",
        "builtins.pow",
        "math.gcd",
        "eval",
        "builtins.eval",
        "exec",
        "builtins.exec",
        "compile",
        "builtins.compile",
    }
)

DYNAMIC_IMPORT_FUNCTIONS = frozenset(
    {
        "builtins.__import__",
        "importlib.__import__",
        "importlib.import_module",
    }
)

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


def _string_length(node: ast.AST) -> int | None:
    """Best-effort length of a constant string expression.

    Handles plain literals and the ``"ab" + "cd"`` / ``"0" * 64`` forms used
    to disguise a hex table from a naive constant check.
    """

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return len(node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _string_length(node.left)
        right = _string_length(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left = _string_length(node.left)
        right = _string_length(node.right)
        if left is not None and right is not None:
            return left * right
        # One operand is a repeat count, the other a string.
        if left is None and isinstance(node.left, ast.Constant) and isinstance(node.left.value, int):
            right = _string_length(node.right)
            return None if right is None else right * node.left.value
        if right is None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, int):
            left = _string_length(node.left)
            return None if left is None else left * node.right.value
    return None


def _range_length(node: ast.AST) -> int | None:
    """Return the length of a literal ``range(...)`` call, else ``None``."""

    if not isinstance(node, ast.Call):
        return None
    if _dotted_name(node.func) != "range":
        return None
    arguments: list[int] = []
    for argument in node.args:
        if not (isinstance(argument, ast.Constant) and isinstance(argument.value, int)):
            return None
        arguments.append(argument.value)
    if len(arguments) == 1:
        return arguments[0]
    if len(arguments) == 2:
        return max(0, arguments[1] - arguments[0])
    return None


def _comprehension_length(node: ast.GeneratorExp | ast.ListComp) -> int | None:
    """Return the implied size of a comprehension over a literal range."""

    if not node.generators:
        return None
    return _range_length(node.generators[0].iter)


def _call_table_size(node: ast.Call) -> int | None:
    """Return the number of entries produced by a table-building call."""

    name = _dotted_name(node.func)

    if name in {"bytes.fromhex", "bytearray.fromhex"} and node.args:
        characters = _string_length(node.args[0])
        if characters is not None:
            return characters // 2

    if name in {"bytes", "bytearray"} and len(node.args) == 1:
        argument = node.args[0]
        if isinstance(argument, (ast.GeneratorExp, ast.ListComp)):
            return _comprehension_length(argument)
        if isinstance(argument, (ast.List, ast.Tuple)):
            return _literal_size(argument)

    return None


def _literal_size(node: ast.AST) -> int | None:
    """Count the leaf elements of a literal table expression.

    Nested lists/tuples are flattened, dict values are counted, and ``+``
    concatenations are summed.  Expressions that are not statically countable
    (for example a comprehension directly assigned to a name) return ``None``
    and are therefore allowed.
    """

    if isinstance(node, (ast.List, ast.Tuple)):
        total = 0
        for element in node.elts:
            size = _literal_size(element)
            total += 1 if size is None else size
        return total

    if isinstance(node, ast.Dict):
        total = 0
        for value in node.values:
            size = _literal_size(value)
            total += 1 if size is None else size
        return total

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _literal_size(node.left)
        right = _literal_size(node.right)
        if left is not None and right is not None:
            return left + right

    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return len(node.value)

    if isinstance(node, ast.Call):
        return _call_table_size(node)

    return None


class _RuleVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, imports: dict[str, str]) -> None:
        self.filename = filename
        self.imports = imports
        self.violations: set[Violation] = set()

    def _add(self, line: int, message: str) -> None:
        self.violations.add(Violation(self.filename, line, message))

    def _resolve_name(self, name: str) -> str:
        # Builtins are always treated as builtins, even if a local alias exists.
        if name in {"pow", "eval", "exec", "compile"}:
            return f"builtins.{name}"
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

    def _resolve_callable(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self._resolve_name(node.id)
        return self._resolve_dotted(_dotted_name(node))

    def _flag_forbidden_function(self, line: int, resolved: str) -> None:
        if resolved in FORBIDDEN_FUNCTIONS:
            self._add(line, f"forbidden use of {resolved!r}")

    def _is_builtins_object(self, node: ast.AST) -> bool:
        """Whether *node* evaluates to the ``builtins`` module or its dict."""

        if isinstance(node, ast.Name):
            return node.id == "__builtins__" or self._resolve_name(node.id) == "builtins"

        if isinstance(node, ast.Attribute):
            return self._resolve_dotted(_dotted_name(node)) in {
                "builtins.__dict__",
                "__builtins__.__dict__",
            }

        if isinstance(node, ast.Call):
            resolved = self._resolve_callable(node.func)
            if resolved in {"vars", "builtins.vars"} and node.args:
                return self._is_builtins_object(node.args[0])

        return False

    def _check_table(self, node: ast.AST, kind: str) -> None:
        if _literal_size(node) == TABLE_LENGTH:
            self._add(
                getattr(node, "lineno", 0),
                f"literal {TABLE_LENGTH}-entry {kind} table is forbidden "
                f"in {Path(self.filename).name}",
            )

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
        if node.attr == "__pow__":
            self._add(
                node.lineno,
                "forbidden use of '__pow__' (implement exponentiation explicitly)",
            )
        resolved = self._resolve_dotted(_dotted_name(node))
        self._flag_forbidden_function(node.lineno, resolved)
        self.generic_visit(node)

    # -- builtins lookups -------------------------------------------------
    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self._is_builtins_object(node.value):
            key = node.slice
            if isinstance(key, ast.Constant) and key.value in FORBIDDEN_BUILTIN_NAMES:
                self._add(
                    node.lineno,
                    f"forbidden builtins lookup {key.value!r}",
                )
        self.generic_visit(node)

    # -- calls ------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        resolved_function = self._resolve_callable(node.func)

        if resolved_function in DYNAMIC_IMPORT_FUNCTIONS:
            argument: ast.AST | None = None
            if node.args:
                argument = node.args[0]
            else:
                for keyword in node.keywords:
                    if keyword.arg in {"name", None}:
                        argument = keyword.value
                        break
            if not (
                isinstance(argument, ast.Constant) and isinstance(argument.value, str)
            ):
                self._add(
                    node.lineno,
                    "dynamic import requires a plain string literal module name",
                )
            elif _root(argument.value) in FORBIDDEN_MODULES:
                self._add(
                    node.lineno,
                    f"forbidden dynamic import {argument.value!r}",
                )

        if resolved_function in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            target, attribute = node.args[0], node.args[1]
            if (
                self._is_builtins_object(target)
                and isinstance(attribute, ast.Constant)
                and attribute.value in FORBIDDEN_BUILTIN_NAMES
            ):
                self._add(
                    node.lineno,
                    f"forbidden builtins lookup {attribute.value!r}",
                )

        self._check_table(node, "call")
        self.generic_visit(node)

    # -- literal 256-entry tables ---------------------------------------
    def visit_List(self, node: ast.List) -> None:
        self._check_table(node, "list")
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        self._check_table(node, "tuple")
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        self._check_table(node, "dict")
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add):
            self._check_table(node, "concatenated")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, bytes) and len(node.value) == TABLE_LENGTH:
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
