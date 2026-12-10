#!/usr/bin/env python3
"""Regenerate ``docs/TEST_RESULTS.md`` from a real pytest run.

The script is standard-library only.  It:

1. runs the full test suite in a subprocess with ``--junitxml`` pointing at a
   temporary directory;
2. parses the JUnit XML, counts outcomes per test file and in total, and lists
   every test case with its PASS/FAIL/SKIP outcome;
3. imports ``tests/vectors.py`` as data (never a hand-written copy) and lists
   every official vector with its module and source;
4. writes the Markdown report.

CI results are deliberately not invented: the report leaves a placeholder that
points at GitHub Actions.
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import importlib.util
import platform
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

# Repository root is the parent of scripts/.  All paths written to the report
# are relative to it; no absolute path or user name is recorded.
REPO_ROOT = Path(__file__).resolve().parents[1]
VECTOR_MODULE = REPO_ROOT / "tests" / "vectors.py"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "TEST_RESULTS.md"

# The tests consume VECTORS generically, so a vector is exercised by the test
# module for its ``module`` field.  The mapping is data-free (it only names
# files); the vectors themselves are read from tests/vectors.py.
TEST_MODULE_BY_VECTOR_MODULE = {
    "numtheory": "tests/test_numtheory.py",
    "gf256": "tests/test_gf256.py",
    "aes": "tests/test_aes.py",
    "modes": "tests/test_modes.py",
    "sha256": "tests/test_sha256.py",
    "mac": "tests/test_hmac.py",
    "rsa": "tests/test_rsa.py",
}

PYTEST_COMMAND = "python -m pytest -q"


def _run_pytest() -> tuple[Path, int]:
    """Run the full suite and return (junit_xml_path, returncode)."""

    temporary = tempfile.TemporaryDirectory(prefix="cse242-results-")
    xml_path = Path(temporary.name) / "junit.xml"
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        f"--junitxml={xml_path}",
    ]
    import subprocess

    print(f"running: {PYTEST_COMMAND}", file=sys.stderr)
    completed = subprocess.run(command, cwd=REPO_ROOT, check=False)
    # Keep the temporary directory alive until the caller has parsed the XML.
    _run_pytest.temporary = temporary  # type: ignore[attr-defined]
    return xml_path, completed.returncode


def _test_file_of(case: ET.Element) -> str:
    file_attr = case.get("file")
    if file_attr:
        return file_attr
    classname = case.get("classname", "")
    return classname.replace(".", "/") + ".py"


def _parse_junit(xml_path: Path) -> dict[str, object]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")

    per_file: dict[str, dict[str, object]] = {}
    totals = {
        "tests": 0,
        "passed": 0,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "time": 0.0,
    }

    for suite in suites:
        for case in suite.findall("testcase"):
            name = _test_file_of(case)
            bucket = per_file.setdefault(
                name,
                {"tests": 0, "passed": 0, "failed": 0, "errors": 0,
                 "skipped": 0, "time": 0.0, "cases": []},
            )
            bucket["tests"] = int(bucket["tests"]) + 1
            duration = float(case.get("time", "0") or 0)
            bucket["time"] = float(bucket["time"]) + duration

            if case.find("failure") is not None:
                outcome = "FAIL"
                bucket["failed"] = int(bucket["failed"]) + 1
                totals["failed"] += 1
            elif case.find("error") is not None:
                outcome = "ERROR"
                bucket["errors"] = int(bucket["errors"]) + 1
                totals["errors"] += 1
            elif case.find("skipped") is not None:
                outcome = "SKIP"
                bucket["skipped"] = int(bucket["skipped"]) + 1
                totals["skipped"] += 1
            else:
                outcome = "PASS"
                bucket["passed"] = int(bucket["passed"]) + 1
                totals["passed"] += 1
            totals["tests"] += 1
            totals["time"] += duration

            cases = bucket["cases"]
            assert isinstance(cases, list)
            cases.append(
                {
                    "name": case.get("name", "<unnamed>"),
                    "outcome": outcome,
                    "time": duration,
                }
            )

    return {"per_file": per_file, "totals": totals}


def _load_vectors() -> tuple[list[object], dict[str, str]]:
    """Import tests/vectors.py and return (VECTORS, SOURCES)."""

    spec = importlib.util.spec_from_file_location("cse242_vectors_data", VECTOR_MODULE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {VECTOR_MODULE.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return list(module.VECTORS), dict(module.SOURCES)


def _md_escape(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _plural(count: object, word: str) -> str:
    return word if int(count) == 1 else word + "s"


def _render(data: dict[str, object], vectors: list[object], sources: dict[str, str],
            output_label: str) -> str:
    totals = data["totals"]  # type: ignore[index]
    per_file = data["per_file"]  # type: ignore[index]

    lines: list[str] = []
    lines.append("# Test Results")
    lines.append("")
    lines.append(
        "This file is **generated** by `scripts/gen_test_results.py`; do not "
        "edit it by hand."
    )
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    lines.append(f"- Python: `{platform.python_version()}`")
    lines.append(f"- Command: `{PYTEST_COMMAND}` (run from the repository root)")
    lines.append(
        "- Generated: "
        + _datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    )
    lines.append(f"- Output: `{output_label}`")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("|---|---|")
    for key, label in (
        ("tests", "Tests collected"),
        ("passed", "Passed"),
        ("failed", "Failed"),
        ("errors", "Errors"),
        ("skipped", "Skipped"),
    ):
        lines.append(f"| {label} | {totals[key]} |")
    lines.append(f"| Suite time | {float(totals['time']):.2f} s |")
    lines.append("")

    lines.append("## Tests per file")
    lines.append("")
    lines.append("| Test file | Tests | Passed | Failed | Errors | Skipped | Time (s) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for name in sorted(per_file):
        bucket = per_file[name]
        lines.append(
            f"| `{_md_escape(name)}` | {bucket['tests']} | {bucket['passed']} | "
            f"{bucket['failed']} | {bucket['errors']} | {bucket['skipped']} | "
            f"{float(bucket['time']):.2f} |"
        )
    lines.append(
        f"| **Total** | **{totals['tests']}** | **{totals['passed']}** | "
        f"**{totals['failed']}** | **{totals['errors']}** | "
        f"**{totals['skipped']}** | **{float(totals['time']):.2f}** |"
    )
    lines.append("")

    lines.append("## Every test result")
    lines.append("")
    lines.append(
        "One row per test case, grouped by test file and kept in the order "
        "pytest recorded it. `PASS` means the JUnit element had no `failure`, "
        "`error` or `skipped` child; `FAIL`, `ERROR` and `SKIP` correspond to "
        "those elements. Names are exactly as pytest recorded them, including "
        "parametrisation."
    )
    lines.append("")
    for name in sorted(per_file):
        bucket = per_file[name]
        cases = bucket["cases"]
        assert isinstance(cases, list)
        lines.append(f"### `{name}`")
        lines.append("")
        lines.append(
            f"{bucket['tests']} tests: {bucket['passed']} passed, "
            f"{bucket['failed']} failed, "
            f"{bucket['errors']} {_plural(bucket['errors'], 'error')}, "
            f"{bucket['skipped']} skipped, {float(bucket['time']):.2f} s."
        )
        lines.append("")
        lines.append("| Test | Result | Time (s) |")
        lines.append("|---|---|---:|")
        for case in cases:
            lines.append(
                f"| `{_md_escape(case['name'])}` | {case['outcome']} | "
                f"{float(case['time']):.3f} |"
            )
        lines.append("")

    lines.append("## Official vectors in `tests/vectors.py`")
    lines.append("")
    lines.append(
        "The rows below are read from `tests/vectors.py`; the script never "
        "duplicates their values by hand. The consuming test file is the file "
        "that iterates `VECTORS` for that module. The `Result` column is the "
        "outcome of that test file in the run above (`PASS` when the file had "
        "no failure or error), not a separate per-vector assertion."
    )
    lines.append("")
    lines.append("| ID | Module | Source | Description | Consumed by | Result |")
    lines.append("|---|---|---|---|---|---|")
    for vector in vectors:
        test_file = TEST_MODULE_BY_VECTOR_MODULE.get(vector.module, "UNVERIFIED")
        bucket = per_file.get(test_file)
        if isinstance(bucket, dict) and not bucket["failed"] and not bucket["errors"]:
            result = "PASS"
        elif bucket is None:
            result = "UNVERIFIED"
        else:
            result = "FAIL"
        lines.append(
            f"| `{_md_escape(vector.id)}` | {_md_escape(vector.module)} | "
            f"{_md_escape(vector.source)} | {_md_escape(vector.description)} | "
            f"`{_md_escape(test_file)}` | {result} |"
        )
    lines.append("")
    lines.append(
        f"Total vectors declared: **{len(vectors)}**. "
        f"Source documents declared: {len(sources)}."
    )
    lines.append("")

    lines.append("## CI")
    lines.append("")
    lines.append(
        "CI results are taken from GitHub Actions and are not generated by this "
        "script. Check the workflow run for the commit under test; do not copy a "
        "result into this file by hand."
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="Markdown output path (default: docs/TEST_RESULTS.md)",
    )
    args = parser.parse_args(argv)

    xml_path, returncode = _run_pytest()
    try:
        data = _parse_junit(xml_path)
    finally:
        temporary = getattr(_run_pytest, "temporary", None)
        if temporary is not None:
            temporary.cleanup()

    vectors, sources = _load_vectors()
    output = Path(args.output)
    try:
        output_label = output.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        output_label = output.name
    text = _render(data, vectors, sources, output_label)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    print(f"wrote {output_label}", file=sys.stderr)
    return 0 if returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
