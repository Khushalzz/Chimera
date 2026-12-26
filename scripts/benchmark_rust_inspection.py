#!/usr/bin/env python3
"""Benchmark the Python and Rust inspectors on the same synthetic ELF input."""

from __future__ import annotations

import argparse
from functools import partial
import importlib.machinery
import json
import os
from pathlib import Path
import platform
import runpy
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def peak_rss_bytes():
    try:
        import resource
    except ImportError:
        return None
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == "darwin" else value * 1024


def child(backend, path):
    from chimera.artifact_inspection import inspect_artifact

    before = peak_rss_bytes()
    start = time.perf_counter_ns()
    result = inspect_artifact(path, backend=backend)
    elapsed = time.perf_counter_ns() - start
    if result.inspection_backend != backend or result.format != "ELF":
        raise RuntimeError("unexpected inspection result")
    return {"first_inspection_ns": elapsed, "peak_rss_before_bytes": before,
            "peak_rss_after_bytes": peak_rss_bytes()}


def measure(operation, count):
    for _ in range(min(5, count)):
        operation()
    samples = []
    for _ in range(count):
        start = time.perf_counter_ns()
        operation()
        samples.append(time.perf_counter_ns() - start)
    return {"median_ns": statistics.median(samples), "samples_ns": samples}


def cold(backend, path, count):
    samples = []
    for _ in range(count):
        start = time.perf_counter_ns()
        result = subprocess.run(
            [sys.executable, __file__, "--child", backend, str(path)],
            capture_output=True, text=True, check=True,
        )
        wall = time.perf_counter_ns() - start
        samples.append({**json.loads(result.stdout), "subprocess_wall_ns": wall})
    return samples


def run(args):
    from chimera import rust_core
    from chimera.artifact_inspection import inspect_artifact

    extension = rust_core.load_extension()
    if extension is None or not isinstance(extension.__loader__, importlib.machinery.ExtensionFileLoader):
        raise RuntimeError("build or install the compiled Chimera extension first")

    fixtures = runpy.run_path(str(ROOT / "tests" / "phase3_fixtures.py"))
    small_blob = fixtures["elf64_x86_64_dynamic"]()
    large_bytes = args.large_mib * 1024**2
    with tempfile.TemporaryDirectory(prefix="chimera-benchmark-") as directory:
        small = Path(directory) / "small.elf"
        large = Path(directory) / "large.elf"
        small.write_bytes(small_blob)
        with large.open("wb") as stream:
            stream.write(small_blob)
            stream.truncate(large_bytes)
        batch = [small, large, *([small] * (args.batch_size - 2))]
        results = {}
        for backend in ("python", "rust"):
            operation = partial(inspect_artifact, backend=backend)
            results[backend] = {
                "cold_small": cold(backend, small, args.cold_samples),
                "cold_large": cold(backend, large, args.cold_samples),
                "warm_small": measure(lambda: operation(small), args.warm_samples),
                "warm_large": measure(lambda: operation(large), args.large_samples),
                "batch": measure(lambda: [operation(path) for path in batch], args.batch_samples),
            }
            results[backend]["batch"]["files_per_second"] = (
                args.batch_size * 1e9 / results[backend]["batch"]["median_ns"]
            )
        binding = {
            "python_empty_call": measure(lambda: None, args.warm_samples),
            "rust_core_info_json": measure(extension.core_info_json, args.warm_samples),
            "rust_inspect_bytes_json": measure(
                lambda: extension.inspect_bytes_json(small_blob), args.warm_samples
            ),
            "rust_inspect_bytes_decoded": measure(
                lambda: rust_core.inspect_bytes(small_blob), args.warm_samples
            ),
        }

    cpu = platform.processor()
    if sys.platform == "linux":
        with open("/proc/cpuinfo") as cpuinfo:
            cpu = next((line.split(":", 1)[1].strip() for line in cpuinfo
                        if line.startswith("model name")), cpu)
    return {
        "host": {"platform": platform.platform(), "machine": platform.machine(),
                 "cpu": cpu, "visible_cpus": os.cpu_count(), "python": sys.version,
                 "rustc": args.rustc_version, "extension": extension.__file__,
                 "rust_core": rust_core.core_info()},
        "workload": {"small_bytes": len(small_blob), "large_bytes": large_bytes,
                     "batch_size": args.batch_size, "batch_large_files": 1},
        "backends": results,
        "binding": binding,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rustc-version",
                        help="Compiler version used for the extension under test")
    parser.add_argument("--large-mib", type=int, default=32)
    parser.add_argument("--warm-samples", type=int, default=1000)
    parser.add_argument("--large-samples", type=int, default=40)
    parser.add_argument("--cold-samples", type=int, default=12)
    parser.add_argument("--batch-samples", type=int, default=40)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--child", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        print(json.dumps(child(*args.child)))
        return
    if (min(args.warm_samples, args.large_samples, args.cold_samples, args.batch_samples) < 1
            or not 1 <= args.large_mib <= 512 or args.batch_size < 2):
        parser.error("sample counts must be positive, large-mib must be 1–512, and batch-size at least 2")
    output = json.dumps(run(args), indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
