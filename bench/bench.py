#!/usr/bin/env python3
"""Reproducible benchmarks for the cse242crypto library, ours vs reference.

Usage, from the repository root::

    python bench/bench.py
    python bench/bench.py --quick
    python bench/bench.py --csv docs/benchmark.csv --charts docs

The project implementation is timed through its public API, unchanged.  The
same script also times the reference implementations on the same inputs, so the
comparison in the report is measured rather than asserted:

* ``hashlib`` and the standard-library ``hmac`` for hashing and HMAC;
* pycryptodome ``AES`` in CBC mode (with PKCS#7 padding) for the modes;
* pycryptodome ``RSA`` with ``pkcs1_15`` for signing and verification;
* the built-in ``pow(a, e, m)`` for modular exponentiation.

This is a benchmark script, not part of the library: importing reference
libraries here is allowed.  ``cse242crypto/`` still imports none of them, which
``tests/test_rules.py`` enforces.

Method
------
* Timer: ``time.perf_counter`` around one complete call.
* Warm-up: one untimed call of each operation on 1 KiB input (or on the
  smallest configured size) before its timed repetitions.  The code is pure
  Python with no JIT, so the warm-up only removes first-call import/allocation
  noise; it does not change the measured algorithm.
* Repetitions: 3 per size for hashing, HMAC, CBC and the file tool; 3 for RSA
  key generation; 20 for RSA sign/verify (they are cheap); 5 for ``modexp``.
  ``--quick`` uses 1 KiB only, 1 repetition and 1 key generation so the script
  can be smoke-tested in a few seconds.
* Reported: mean and median wall-clock time, plus throughput in MiB/s
  (1 MiB = 1,048,576 bytes) for the data-oriented operations.
* Sizes: 1 KiB, 64 KiB and 256 KiB.  A 1 MiB row is deliberately omitted: one
  AES-CBC encryption of 1 MiB costs about 13 s and one decryption about 28 s on
  the reference machine, which would make the full matrix take many minutes.
  The 1 MiB round trip is covered by a slow test.

Outputs
-------
* Markdown environment block and tables on stdout, ready to paste into a
  report.
* ``--csv PATH``: one row per measurement, with an ``implementation`` column.
* ``--charts DIR``: two PNG charts (throughput and RSA) when matplotlib is
  installed.  Without matplotlib the CSV is still written and the script says
  the charts were skipped.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac as stdlib_hmac
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

# Allow running the script directly from a source checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cse242crypto import filetool, mac, modes, numtheory, rsa, sha256  # noqa: E402

try:  # Reference implementations, benchmarks only.
    from Crypto.Cipher import AES as RefAES
    from Crypto.Hash import SHA256 as RefSHA256
    from Crypto.PublicKey import RSA as RefRSA
    from Crypto.Signature import pkcs1_15 as RefPKCS1
    from Crypto.Util.Padding import pad as ref_pad
    from Crypto.Util.Padding import unpad as ref_unpad

    HAVE_REFERENCE = True
except ImportError:  # pragma: no cover - depends on the environment
    HAVE_REFERENCE = False

DEFAULT_SIZES = (1024, 64 * 1024, 256 * 1024)
REPS_DATA = 3
REPS_RSA_KEYGEN = 3
REPS_RSA_SIGN = 20
REPS_MODEXP = 5
AES_KEY = bytes(range(16))  # public benchmark key, not a secret
MAC_KEY = bytes(range(16, 48))  # public benchmark key, not a secret
IV = bytes(range(16))  # public benchmark IV
RSA_MESSAGE = b"benchmark message\n" * 64  # 1152 bytes, public data

# 2048-bit inputs for the modular-exponentiation comparison.  Neither value is
# a secret; they only need to be representative in size.
MODEXP_BASE = int.from_bytes(hashlib.sha256(b"base").digest() * 64, "big")
MODEXP_EXP = (1 << 2047) + 12345
MODEXP_MOD = (1 << 2048) - 159


def _payload(size: int) -> bytes:
    """Deterministic, fast-to-build payload of exactly *size* bytes."""

    base = bytes(range(256))
    return (base * (size // len(base) + 1))[:size]


def _timed(function, repeat: int) -> list[float]:
    times: list[float] = []
    for _ in range(repeat):
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    return times


def _row(
    section: str,
    operation: str,
    implementation: str,
    size: int,
    times: list[float],
) -> dict[str, object]:
    mean = statistics.mean(times)
    median = statistics.median(times)
    throughput = (size / (1024 * 1024)) / mean if mean and size else 0.0
    return {
        "section": section,
        "operation": operation,
        "implementation": implementation,
        "size_bytes": size,
        "reps": len(times),
        "mean_s": mean,
        "median_s": median,
        "throughput_mib_s": throughput,
    }


def _print_table(title: str, rows: list[dict[str, object]], unit: str) -> None:
    print(f"\n### {title}\n")
    if unit == "size":
        print(
            "| Operation | Implementation | Size | Reps | Mean (s) | Median (s) "
            "| Throughput (MiB/s) |"
        )
        print("|---|---|---:|---:|---:|---:|---:|")
        for row in rows:
            print(
                "| {operation} | {implementation} | {size_bytes} B | {reps} "
                "| {mean_s:.4f} | {median_s:.4f} "
                "| {throughput_mib_s:.3f} |".format(**row)
            )
    else:
        print("| Operation | Implementation | Reps | Mean (s) | Median (s) |")
        print("|---|---|---:|---:|---:|")
        for row in rows:
            print(
                "| {operation} | {implementation} | {reps} | {mean_s:.6f} "
                "| {median_s:.6f} |".format(**row)
            )


def _environment() -> list[tuple[str, str]]:
    cpu = "unknown"
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        cpu = platform.processor() or "unknown"
    rows = [
        ("Python", sys.version.split()[0]),
        ("Implementation", platform.python_implementation()),
        ("Operating system", platform.platform()),
        ("CPU", cpu),
        ("Logical CPUs", str(os.cpu_count() or "unknown")),
        ("Reference libraries", "pycryptodome" if HAVE_REFERENCE else "unavailable"),
    ]
    return rows


def bench_hash_and_hmac(
    rows: list[dict[str, object]], sizes: tuple[int, ...], reps: int
) -> None:
    # One untimed warm-up per operation.
    sha256.sha256(_payload(sizes[0]))
    mac.hmac_sha256(MAC_KEY, _payload(sizes[0]))
    hashlib.sha256(_payload(sizes[0])).digest()
    stdlib_hmac.new(MAC_KEY, _payload(sizes[0]), hashlib.sha256).digest()

    for size in sizes:
        data = _payload(size)
        rows.append(
            _row("SHA-256", "sha256", "ours", size,
                 _timed(lambda: sha256.sha256(data), reps))
        )
        rows.append(
            _row("SHA-256", "sha256", "hashlib", size,
                 _timed(lambda: hashlib.sha256(data).digest(), reps))
        )
        rows.append(
            _row("HMAC-SHA256", "hmac_sha256", "ours", size,
                 _timed(lambda: mac.hmac_sha256(MAC_KEY, data), reps))
        )
        rows.append(
            _row(
                "HMAC-SHA256",
                "hmac_sha256",
                "stdlib hmac",
                size,
                _timed(
                    lambda: stdlib_hmac.new(MAC_KEY, data, hashlib.sha256).digest(),
                    reps,
                ),
            )
        )


def bench_aes_cbc(
    rows: list[dict[str, object]], sizes: tuple[int, ...], reps: int
) -> None:
    warm = _payload(sizes[0])
    modes.cbc_encrypt(AES_KEY, IV, warm)
    modes.cbc_decrypt(AES_KEY, IV, modes.cbc_encrypt(AES_KEY, IV, warm))

    for size in sizes:
        data = _payload(size)
        # Ciphertexts are prepared outside the timed region so decryption is
        # measured alone (CBC decrypt is not given the encryption cost).
        ciphertexts = [modes.cbc_encrypt(AES_KEY, IV, data) for _ in range(reps)]
        index = 0

        def decrypt_once() -> None:
            nonlocal index
            modes.cbc_decrypt(AES_KEY, IV, ciphertexts[index % reps])
            index += 1

        rows.append(
            _row("AES-128-CBC encrypt", "cbc_encrypt", "ours", size,
                 _timed(lambda: modes.cbc_encrypt(AES_KEY, IV, data), reps))
        )
        rows.append(
            _row("AES-128-CBC decrypt", "cbc_decrypt", "ours", size,
                 _timed(decrypt_once, reps))
        )

        if HAVE_REFERENCE:
            padded = ref_pad(data, 16)
            reference_ct = RefAES.new(AES_KEY, RefAES.MODE_CBC, IV).encrypt(padded)
            rows.append(
                _row(
                    "AES-128-CBC encrypt",
                    "cbc_encrypt",
                    "pycryptodome",
                    size,
                    _timed(
                        lambda: RefAES.new(AES_KEY, RefAES.MODE_CBC, IV).encrypt(
                            padded
                        ),
                        reps,
                    ),
                )
            )
            rows.append(
                _row(
                    "AES-128-CBC decrypt",
                    "cbc_decrypt",
                    "pycryptodome",
                    size,
                    _timed(
                        lambda: ref_unpad(
                            RefAES.new(AES_KEY, RefAES.MODE_CBC, IV).decrypt(
                                reference_ct
                            ),
                            16,
                        ),
                        reps,
                    ),
                )
            )


def bench_rsa(rows: list[dict[str, object]], keygen_reps: int, sign_reps: int) -> None:
    # Warm-up key generation is untimed; the key itself is never printed.
    rsa.generate_keypair(2048)
    keygen_times: list[float] = []
    public = private = None
    for _ in range(keygen_reps):
        start = time.perf_counter()
        public, private = rsa.generate_keypair(2048)
        keygen_times.append(time.perf_counter() - start)
    rows.append(
        _row("RSA-2048 key generation", "generate_keypair(2048)", "ours", 0,
             keygen_times)
    )

    assert public is not None and private is not None
    signature = rsa.sign(RSA_MESSAGE, private)  # warm-up
    sign_times = _timed(lambda: rsa.sign(RSA_MESSAGE, private), sign_reps)
    assert rsa.verify(RSA_MESSAGE, signature, public)
    verify_times = _timed(
        lambda: rsa.verify(RSA_MESSAGE, signature, public), sign_reps
    )
    rows.append(_row("RSA-2048 sign", "sign(1152 B message)", "ours", 0, sign_times))
    rows.append(
        _row("RSA-2048 verify", "verify(1152 B message)", "ours", 0, verify_times)
    )

    if not HAVE_REFERENCE:
        return

    n, e, d, p, q = public.n, public.e, private.d, private.p, private.q
    reference_key = RefRSA.construct((n, e, d, p, q))
    reference_digest = RefSHA256.new(RSA_MESSAGE)
    reference_signature = RefPKCS1.new(reference_key).sign(reference_digest)

    rows.append(
        _row(
            "RSA-2048 sign",
            "sign(1152 B message)",
            "pycryptodome",
            0,
            _timed(
                lambda: RefPKCS1.new(reference_key).sign(
                    RefSHA256.new(RSA_MESSAGE)
                ),
                sign_reps,
            ),
        )
    )
    rows.append(
        _row(
            "RSA-2048 verify",
            "verify(1152 B message)",
            "pycryptodome",
            0,
            _timed(
                lambda: RefPKCS1.new(reference_key).verify(
                    RefSHA256.new(RSA_MESSAGE), reference_signature
                ),
                sign_reps,
            ),
        )
    )
    keygen_ref_times: list[float] = []
    for _ in range(keygen_reps):
        start = time.perf_counter()
        RefRSA.generate(2048)
        keygen_ref_times.append(time.perf_counter() - start)
    rows.append(
        _row("RSA-2048 key generation", "generate_keypair(2048)",
             "pycryptodome", 0, keygen_ref_times)
    )


def bench_modexp(rows: list[dict[str, object]], reps: int) -> None:
    """Square-and-multiply versus the built-in three-argument ``pow``."""

    numtheory.modexp(MODEXP_BASE, 65537, MODEXP_MOD)  # warm-up
    rows.append(
        _row("Modular exponentiation", "2048-bit base, 2048-bit exponent",
             "ours modexp", 0,
             _timed(lambda: numtheory.modexp(MODEXP_BASE, MODEXP_EXP, MODEXP_MOD),
                    reps))
    )
    rows.append(
        _row("Modular exponentiation", "2048-bit base, 2048-bit exponent",
             "builtin pow", 0,
             _timed(lambda: pow(MODEXP_BASE, MODEXP_EXP, MODEXP_MOD), reps))
    )


def bench_file_tool(
    rows: list[dict[str, object]], sizes: tuple[int, ...], reps: int
) -> None:
    with tempfile.TemporaryDirectory(prefix="cse242-bench-") as directory:
        base = Path(directory)
        # Warm-up on the smallest size.
        warm = base / "warm.bin"
        warm.write_bytes(_payload(sizes[0]))
        filetool.encrypt_file(warm, base / "warm.enc", AES_KEY, MAC_KEY)
        filetool.decrypt_file(base / "warm.enc", base / "warm.dec", AES_KEY, MAC_KEY)

        for size in sizes:
            source = base / f"input-{size}.bin"
            source.write_bytes(_payload(size))

            encrypt_times: list[float] = []
            containers: list[Path] = []
            for index in range(reps):
                container = base / f"out-{size}-{index}.enc"
                start = time.perf_counter()
                filetool.encrypt_file(source, container, AES_KEY, MAC_KEY)
                encrypt_times.append(time.perf_counter() - start)
                containers.append(container)

            decrypt_times: list[float] = []
            for index, container in enumerate(containers):
                restored = base / f"out-{size}-{index}.dec"
                start = time.perf_counter()
                filetool.decrypt_file(container, restored, AES_KEY, MAC_KEY)
                decrypt_times.append(time.perf_counter() - start)

            rows.append(
                _row("File tool encrypt", "encrypt_file", "ours", size,
                     encrypt_times)
            )
            rows.append(
                _row("File tool decrypt", "decrypt_file", "ours", size,
                     decrypt_times)
            )


def _write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "section",
                "operation",
                "implementation",
                "size_bytes",
                "reps",
                "mean_s",
                "median_s",
                "throughput_mib_s",
            ],
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    **row,
                    "mean_s": f"{row['mean_s']:.9f}",
                    "median_s": f"{row['median_s']:.9f}",
                    "throughput_mib_s": f"{row['throughput_mib_s']:.6f}",
                }
            )


def _grouped_bars(plt, rows, sections, metric, ylabel, title, path, log_scale):
    """Draw a grouped bar chart for the given sections and metric."""

    implementations = sorted({row["implementation"] for row in rows
                              if row["section"] in sections})
    positions = range(len(sections))
    width = 0.8 / max(len(implementations), 1)

    figure, axes = plt.subplots(figsize=(9, 4.8))
    for index, implementation in enumerate(implementations):
        values = []
        for section in sections:
            match = [
                row for row in rows
                if row["section"] == section
                and row["implementation"] == implementation
            ]
            values.append(float(match[0][metric]) if match else 0.0)
        offsets = [position + index * width - 0.4 + width / 2 for position in positions]
        bars = axes.bar(offsets, values, width=width, label=implementation)
        for bar, value in zip(bars, values):
            if value:
                axes.annotate(
                    f"{value:.3g}",
                    (bar.get_x() + bar.get_width() / 2, value),
                    textcoords="offset points",
                    xytext=(0, 3),
                    ha="center",
                    fontsize=7,
                )
    axes.set_xticks(list(positions))
    axes.set_xticklabels(sections, fontsize=8)
    axes.set_ylabel(ylabel)
    axes.set_title(title)
    if log_scale:
        axes.set_yscale("log")
    axes.legend(fontsize=8)
    figure.tight_layout()
    figure.savefig(path, dpi=110)
    plt.close(figure)
    print(f"chart written to {path}", file=sys.stderr)


def _write_charts(directory: Path, rows: list[dict[str, object]],
                  sizes: tuple[int, ...]) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print(
            "matplotlib is not available; charts skipped, CSV kept",
            file=sys.stderr,
        )
        return

    directory.mkdir(parents=True, exist_ok=True)
    largest = max(sizes)
    data_rows = [row for row in rows if row["size_bytes"] == largest]
    _grouped_bars(
        plt,
        data_rows,
        ["SHA-256", "HMAC-SHA256", "AES-128-CBC encrypt", "AES-128-CBC decrypt"],
        "throughput_mib_s",
        "MiB/s",
        f"Throughput at {largest} bytes (higher is better)",
        directory / "benchmark_throughput.png",
        log_scale=True,
    )
    _grouped_bars(
        plt,
        rows,
        [
            "RSA-2048 key generation",
            "RSA-2048 sign",
            "RSA-2048 verify",
            "Modular exponentiation",
        ],
        "mean_s",
        "seconds (log scale)",
        "RSA-2048 and modular exponentiation wall time (lower is better)",
        directory / "benchmark_rsa.png",
        log_scale=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csv", metavar="PATH", help="write measurements as CSV")
    parser.add_argument(
        "--charts",
        metavar="DIR",
        help="write PNG charts into DIR (requires matplotlib)",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="1 KiB only, one repetition, one key generation (smoke test)",
    )
    args = parser.parse_args()

    sizes = DEFAULT_SIZES
    reps_data = REPS_DATA
    reps_keygen = REPS_RSA_KEYGEN
    reps_sign = REPS_RSA_SIGN
    reps_modexp = REPS_MODEXP
    if args.quick:
        sizes = (1024,)
        reps_data = 1
        reps_keygen = 1
        reps_sign = 3
        reps_modexp = 2

    print("# cse242crypto benchmark\n")
    print("| Property | Value |")
    print("|---|---|")
    for name, value in _environment():
        print(f"| {name} | {value} |")
    print(
        f"\nSizes: {', '.join(f'{size} B' for size in sizes)}. "
        "A 1 MiB row is omitted on purpose: one CBC encryption of 1 MiB takes "
        "about 13 s and one decryption about 28 s, which makes a full matrix "
        "unreasonably long; the 1 MiB round trip is covered by a slow test."
    )
    print(
        f"\nMethod: `time.perf_counter`, one untimed warm-up per operation, "
        f"{reps_data} repetitions per data size, {reps_keygen} per key "
        f"generation, {reps_sign} per signature operation, {reps_modexp} per "
        "modular exponentiation."
    )

    rows: list[dict[str, object]] = []
    started = time.perf_counter()

    bench_hash_and_hmac(rows, sizes, reps_data)
    _print_table(
        "SHA-256 and HMAC-SHA256",
        [row for row in rows if row["section"] in {"SHA-256", "HMAC-SHA256"}],
        "size",
    )

    before = len(rows)
    bench_aes_cbc(rows, sizes, reps_data)
    _print_table("AES-128-CBC", rows[before:], "size")

    before = len(rows)
    bench_rsa(rows, reps_keygen, reps_sign)
    _print_table("RSA-2048", rows[before:], "op")

    before = len(rows)
    bench_modexp(rows, reps_modexp)
    _print_table("Modular exponentiation", rows[before:], "op")

    before = len(rows)
    bench_file_tool(rows, sizes, reps_data)
    _print_table("File tool (CSE2 container, encrypt-then-MAC)", rows[before:], "size")

    print(f"\nTotal benchmark wall time: {time.perf_counter() - started:.1f} s")

    if args.csv:
        path = Path(args.csv)
        _write_csv(path, rows)
        print(f"CSV written to {path}")

    if args.charts:
        _write_charts(Path(args.charts), rows, sizes)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
