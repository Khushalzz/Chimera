#!/usr/bin/env python3
"""Compare legacy and shared MCJIT on four fixed, owned CHIMERA fixtures."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import profile_owned as owned

FIXTURES = ("x86-loop", "x86-bitcount", "x86-call", "virtumera")
EXTENDED_FIXTURES = ("x86-vector-fill", "x86-linux-runtime", "mini-vm")
PAIRS = 10
MODES = ("legacy", "shared")


def counters(result):
    # Reference IR exposes steps; the remaining counters are compared across
    # both DBT modes and every fresh execution.
    return {
        "steps": result.steps,
        "compiled_blocks": result.compiled_blocks,
        "memory_reads": result.memory_reads,
        "memory_writes": result.memory_writes,
        "hot_counts": [[pc, count] for pc, count in result.hot_counts],
    }


def observed(result):
    return (result.status, result.stdout, result.stderr)


def measure_pairs(program, reference, pair_count=PAIRS, *, dbt_options=None):
    expected = observed(reference)
    options = {} if dbt_options is None else dbt_options
    rows = []
    baseline = None
    first_failure = None
    for pair in range(pair_count):
        order = MODES if pair % 2 == 0 else tuple(reversed(MODES))
        row = {"pair": pair + 1, "order": list(order), "runs": {}}
        for mode in order:
            # Each execute allocates/releases its own execution state and engines.
            # No program building, lifting, reference/native verification, JSON
            # conversion, or result comparison is inside the timed interval.
            start = time.perf_counter_ns()
            result = owned.dbt.execute(program, timeout=owned.RUN_TIMEOUT,
                                       output_limit=owned.OUTPUT_LIMIT,
                                       shared_engine=(mode == "shared"), **options)
            duration = time.perf_counter_ns() - start
            actual_counters = counters(result)
            if baseline is None:
                baseline = actual_counters
            output_ok = observed(result) == expected and result.fault is None
            steps_ok = result.steps == reference.steps
            counters_ok = actual_counters == baseline
            record = {
                "elapsed_ns": duration,
                "result": owned.result_record(*observed(result)),
                "fault": result.fault,
                "counters": actual_counters,
                "exact_reference_output": output_ok,
                "exact_reference_steps": steps_ok,
                "exact_dbt_counters": counters_ok,
            }
            row["runs"][mode] = record
            if not (output_ok and steps_ok and counters_ok) and first_failure is None:
                first_failure = f"pair {pair + 1}, {mode}: output, step or counter mismatch"
        rows.append(row)
    times = {mode: [row["runs"][mode]["elapsed_ns"] for row in rows] for mode in MODES}
    medians = {mode: statistics.median(times[mode]) for mode in MODES}
    verified = first_failure is None
    # Only summarize a speedup as valid when every pair passed correctness.
    speedup = (medians["legacy"] / medians["shared"]
               if verified and medians["shared"] > 0 else None)
    return {
        "verified": verified,
        "reason": first_failure,
        "pairs": rows,
        "raw_ns": times,
        "median_ns": medians,
        "legacy_over_shared_median_ratio": speedup,
    }


def benchmark_fixture(name):
    if name not in FIXTURES + EXTENDED_FIXTURES:
        raise ValueError("only the fixed benchmark fixtures are supported")
    spec = owned.FIXTURES[name]
    record = {"fixture": name, "verdict": "error"}
    try:
        with tempfile.TemporaryDirectory(prefix="chimera-owned-multibench-") as td:
            path = owned.build_owned(spec, Path(td))
            record["elf_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            image = owned.load_supported_elf(path)
            if image.machine != 62:
                raise ValueError("expected x86-64 owned fixture")
            program = owned.lift_owned(spec, image)
            options = owned.dbt_options(spec)
            record["admission_options"] = options
            owned.dbt.admit(program, **options)
            reference = owned.ir_eval(program, max_steps=owned.dbt.MAX_STEPS,
                                      output_limit=owned.OUTPUT_LIMIT)
            if reference.fault:
                raise ValueError(f"IR reference failed: {reference.fault}")
            expected = observed(reference)
            record["reference"] = owned.result_record(*expected)
            record["reference_steps"] = reference.steps
            result = measure_pairs(program, reference, dbt_options=options)
            record.update(result)
            if not result["verified"]:
                record["verdict"] = "mismatch"
                return record
            # Original execution is only an independent check after admission and
            # successful IR/DBT evaluation of this fixed fixture. Not timed.
            method, native = owned.native_owned(path, spec)
            record["native"] = {**owned.result_record(*native), "method": method}
            known_ok = ((spec.expected_status is None or native[0] == spec.expected_status)
                        and (spec.expected_stdout is None or native[1] == spec.expected_stdout)
                        and native[2] == b"")
            if native != expected or not known_ok:
                record.update(verdict="mismatch", verified=False,
                              reason="native reference or fixture expectation mismatch",
                              legacy_over_shared_median_ratio=None)
            else:
                record["verdict"] = "verified"
    except (owned.MissingTool, owned.BackendUnavailable) as exc:
        record.update(verdict="unavailable", reason=str(exc))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        record.update(verdict="error", reason=str(exc))
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trust-owned-fixtures", action="store_true",
                        help="explicitly trust these fixed repository-owned fixtures")
    parser.add_argument("--extended", action="store_true",
                        help="run the separate vector/runtime/MiniVM group instead of the default four")
    args = parser.parse_args(argv)
    if not args.trust_owned_fixtures:
        parser.error("explicit --trust-owned-fixtures required")
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        parser.error("native x86-64 Linux required")
    report = {
        "schema_version": 1,
        "pairs_per_fixture": PAIRS,
        "scope": "fixed owned fixtures; serial fresh-run alternating pairs",
        "timing_note": "DBT execute wall-clock nanoseconds: state setup/validation, "
                       "lazy compile, dispatch, teardown; excludes build, lift, "
                       "reference/native execution and comparison. Not execution-only.",
        "fixture_group": "extended" if args.extended else "default",
        "results": [benchmark_fixture(name) for name in (EXTENDED_FIXTURES if args.extended else FIXTURES)],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all(r["verdict"] == "verified" for r in report["results"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
