# Shared MCJIT versus legacy: fixed multi-fixture benchmark

On a native x86-64 Linux host with CHIMERA and its normal dependencies
(including LLVM/llvmlite, GCC and GNU binutils), run from the repository root:

```sh
python scripts/benchmark_shared_owned.py --trust-owned-fixtures > shared-owned.json
python -m unittest discover -s tests -p test_shared_engine_bench.py -v
```

The benchmark accepts no input paths. It reuses the fixed-fixture builder from
`scripts/profile_owned.py` and tests exactly four locally owned workloads:

- x86-loop: small scalar loop
- x86-bitcount: memory/bit-count workload
- x86-call: direct call/return
- VirtuMera: actual rendered terminal puzzle replay

For each fixture, it builds/lifts once and computes the independent IR
reference result. It then performs ten fresh execution pairs, alternating
legacy/shared, shared/legacy, and so on. Each call to `dbt.execute` constructs
and tears down its run-local state and engine(s); no cached native code is
reused between measured runs. All measurements are serial. Native reference
execution occurs outside the timing window.

The measured wall time includes DBT runtime setup and validation, lazy block
compilation, dispatch and cleanup. It does **not** include ELF build, lifting,
independent reference/native execution, or output comparison. It is not
execution-only throughput or a full application benchmark. Run without
concurrent builds or benchmarks for less noisy measurements.

Reports contain exact raw nanoseconds per mode/pair, median per mode, the
legacy median divided by the shared median, result hashes and exact per-run
counters. Raw stdout, stderr and status are compared (not merely hashes) to
the independent IR evaluator, as are step counts. All other DBT counters,
including compiled blocks, memory reads/writes and exact hot-PC visits, must
match across every pair. After successful admission and parity, the original
owned ELF is also observed natively, outside the timers. A mismatch
suppresses the speedup ratio and fails that fixture. A missing dependency or
runtime fault is not a benchmark result. A positive ratio on one fixture does
not establish a general application acceleration, and a ratio below 1 is a
regression to report, not hide.
