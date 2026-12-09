#!/usr/bin/env python3
"""Reproducible benchmarks for the cse242crypto library (P7).

Usage, from the repository root::

    python bench/bench.py
    python bench/bench.py --csv /tmp/cse242-bench.csv

Only the Python standard library is used here (``time``, ``statistics``,
``platform``, ``csv``, ``tempfile``).  Reference crypto libraries are used by
the test-suite, never by this script.  The benchmarks call the public project
API unchanged; no algorithm is modified or specialised for measurement.

Method
------
* Timer: ``time.perf_counter`` around one complete public-API call.
* Warm-up: one untimed call of each operation on 1 KiB input before its
  timed repetitions.  The code is pure Python with no JIT, so the warm-up
  only removes first-call import/allocation noise; it does not change the
  measured algorithm.
* Repetitions: 3 per size for hashing, HMAC, CBC and the file tool; 3 for RSA
  key generation; 20 for RSA sign/verify (they are cheap).
* Reported: mean and median wall-clock time, plus throughput in MiB/s
  (1 MiB = 1,048,576 bytes) for the data-oriented operations.
* Sizes: 1 KiB, 64 KiB and 256 KiB.  A 1 MiB row is deliberately omitted:
  one AES-CBC encryption of 1 MiB costs about 13 s and one decryption about
  29 s on the reference machine, which would make the full matrix take many
  minutes.  The 1 MiB round trip is covered by the slow file-tool test.

The script prints a Markdown environment block and Markdown tables so the
numbers can be pasted into ``docs/TEST_RESULTS.md`` / ``docs/REPORT.md``
unchanged.  ``--csv PATH`` additionally writes one row per measurement.
"""

from __future__ import annotations

import argparse
import csv
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

# Allow running the script directly from a source checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cse242crypto import filetool, mac, modes, rsa, sha256  # noqa: E402

SIZES = (1024, 64 * 1024, 256 * 1024)
REPS_DATA = 3
REPS_RSA_KEYGEN = 3
REPS_RSA_SIGN = 20
AES_KEY = bytes(range(16))  # public benchmark key, not a secret
MAC_KEY = bytes(range(16, 48))  # public benchmark key, not a secret
IV = bytes(range(16))  # public benchmark IV
RSA_MESSAGE = b"benchmark message\n" * 64  # 1152 bytes, public data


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
    size: int,
    times: list[float],
) -> dict[str, object]:
    mean = statistics.mean(times)
    median = statistics.median(times)
    throughput = (size / (1024 * 1024)) / mean if mean else 0.0
    return {
        "section": section,
        "operation": operation,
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
            "| Operation | Size | Reps | Mean (s) | Median (s) "
            "| Throughput (MiB/s) |"
        )
        print("|---|---:|---:|---:|---:|---:|")
        for row in rows:
            print(
                "| {operation} | {size_bytes} B | {reps} | {mean_s:.4f} "
                "| {median_s:.4f} | {throughput_mib_s:.3f} |".format(**row)
            )
    else:
        print("| Operation | Reps | Mean (s) | Median (s) |")
        print("|---|---:|---:|---:|")
        for row in rows:
            print(
                "| {operation} | {reps} | {mean_s:.6f} | {median_s:.6f} |".format(
                    **row
                )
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
    return [
        ("Python", sys.version.split()[0]),
        ("Implementation", platform.python_implementation()),
        ("Operating system", platform.platform()),
        ("CPU", cpu),
        ("Logical CPUs", str(os.cpu_count() or "unknown")),
    ]


def bench_hash_and_hmac(rows: list[dict[str, object]]) -> None:
    # One untimed warm-up per operation.
    sha256.sha256(_payload(1024))
    mac.hmac_sha256(MAC_KEY, _payload(1024))
    for size in SIZES:
        data = _payload(size)
        rows.append(_row("SHA-256", "sha256", size, _timed(lambda: sha256.sha256(data), REPS_DATA)))
        rows.append(
            _row(
                "HMAC-SHA256",
                "hmac_sha256",
                size,
                _timed(lambda: mac.hmac_sha256(MAC_KEY, data), REPS_DATA),
            )
        )


def bench_aes_cbc(rows: list[dict[str, object]]) -> None:
    warm = _payload(1024)
    modes.cbc_encrypt(AES_KEY, IV, warm)
    modes.cbc_decrypt(AES_KEY, IV, modes.cbc_encrypt(AES_KEY, IV, warm))
    for size in SIZES:
        data = _payload(size)
        # Ciphertexts are prepared outside the timed region so decryption is
        # measured alone (CBC decrypt is not given the encryption cost).
        ciphertexts = [modes.cbc_encrypt(AES_KEY, IV, data) for _ in range(REPS_DATA)]
        index = 0

        def decrypt_once() -> None:
            nonlocal index
            modes.cbc_decrypt(AES_KEY, IV, ciphertexts[index % REPS_DATA])
            index += 1

        rows.append(
            _row(
                "AES-128-CBC encrypt",
                "cbc_encrypt",
                size,
                _timed(lambda: modes.cbc_encrypt(AES_KEY, IV, data), REPS_DATA),
            )
        )
        rows.append(
            _row("AES-128-CBC decrypt", "cbc_decrypt", size, _timed(decrypt_once, REPS_DATA))
        )


def bench_rsa(rows: list[dict[str, object]]) -> None:
    # Warm-up key generation is untimed; the key itself is never printed.
    rsa.generate_keypair(2048)
    keygen_times: list[float] = []
    public = private = None
    for _ in range(REPS_RSA_KEYGEN):
        start = time.perf_counter()
        public, private = rsa.generate_keypair(2048)
        keygen_times.append(time.perf_counter() - start)
    rows.append(
        _row("RSA-2048 key generation", "generate_keypair(2048)", 0, keygen_times)
    )

    assert public is not None and private is not None
    signature = rsa.sign(RSA_MESSAGE, private)  # warm-up
    sign_times = _timed(lambda: rsa.sign(RSA_MESSAGE, private), REPS_RSA_SIGN)
    assert rsa.verify(RSA_MESSAGE, signature, public)
    verify_times = _timed(
        lambda: rsa.verify(RSA_MESSAGE, signature, public), REPS_RSA_SIGN
    )
    rows.append(_row("RSA-2048 sign", "sign(1152 B message)", 0, sign_times))
    rows.append(_row("RSA-2048 verify", "verify(1152 B message)", 0, verify_times))


def bench_file_tool(rows: list[dict[str, object]]) -> None:
    with tempfile.TemporaryDirectory(prefix="cse242-bench-") as directory:
        base = Path(directory)
        # Warm-up on the smallest size.
        warm = base / "warm.bin"
        warm.write_bytes(_payload(1024))
        filetool.encrypt_file(warm, base / "warm.enc", AES_KEY, MAC_KEY)
        filetool.decrypt_file(base / "warm.enc", base / "warm.dec", AES_KEY, MAC_KEY)

        for size in SIZES:
            source = base / f"input-{size}.bin"
            source.write_bytes(_payload(size))

            encrypt_times: list[float] = []
            containers: list[Path] = []
            for index in range(REPS_DATA):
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
                _row("File tool encrypt", "encrypt_file", size, encrypt_times)
            )
            rows.append(
                _row("File tool decrypt", "decrypt_file", size, decrypt_times)
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csv", metavar="PATH", help="write measurements as CSV")
    args = parser.parse_args()

    print("# cse242crypto benchmark\n")
    print("| Property | Value |")
    print("|---|---|")
    for name, value in _environment():
        print(f"| {name} | {value} |")
    print(
        f"\nSizes: {', '.join(f'{size} B' for size in SIZES)}. "
        "A 1 MiB row is omitted on purpose: one CBC encryption of 1 MiB takes "
        "about 13 s and one decryption about 29 s, which makes a full matrix "
        "unreasonably long; the 1 MiB round trip is covered by a slow test."
    )
    print(
        f"\nMethod: `time.perf_counter`, one untimed 1 KiB warm-up per operation, "
        f"{REPS_DATA} repetitions per data size, {REPS_RSA_KEYGEN} per key "
        f"generation, {REPS_RSA_SIGN} per signature operation."
    )

    rows: list[dict[str, object]] = []
    started = time.perf_counter()

    bench_hash_and_hmac(rows)
    _print_table(
        "SHA-256 and HMAC-SHA256",
        [row for row in rows if row["section"] in {"SHA-256", "HMAC-SHA256"}],
        "size",
    )

    before = len(rows)
    bench_aes_cbc(rows)
    _print_table("AES-128-CBC", rows[before:], "size")

    before = len(rows)
    bench_rsa(rows)
    _print_table("RSA-2048", rows[before:], "op")

    before = len(rows)
    bench_file_tool(rows)
    _print_table("File tool (CSE2 container, encrypt-then-MAC)", rows[before:], "size")

    print(f"\nTotal benchmark wall time: {time.perf_counter() - started:.1f} s")

    if args.csv:
        with open(args.csv, "w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=[
                    "section",
                    "operation",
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
        print(f"CSV written to {args.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
