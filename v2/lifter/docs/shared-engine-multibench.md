# Shared MCJIT versus legacy: fixed multi-fixture benchmark

On a native x86-64 Linux host with CHIMERA and its normal dependencies
(including LLVM/llvmlite, GCC and GNU binutils), run from the repository root:

```sh
python scripts/benchmark_shared_owned.py --trust-owned-fixtures > shared-owned.json
python scripts/benchmark_shared_owned.py --trust-owned-fixtures --extended > shared-extended.json
python -m unittest discover -s tests -p test_shared_engine_bench.py -v
```

The benchmark accepts no input paths. It reuses the fixed-fixture builder from
`scripts/profile_owned.py` and tests exactly four locally owned workloads by default:

- x86-loop: small scalar loop
- x86-bitcount: memory/bit-count workload
- x86-call: direct call/return
- VirtuMera: actual rendered terminal puzzle replay

The separate `--extended` run measures three additional fixed workloads, not
the default four (60 fresh calls rather than 80):

- x86-vector-fill: owned SSE2 fill, explicit `allow_vector` on lift and
  `allow_vectors` on DBT admission/execution; expected 34 bytes, including 32
  repeated 0xa7 bytes within zero boundaries.
- x86-linux-runtime: owned single-process freestanding fixture exercising
  anonymous mmap, virtual FS base/TID handling; explicit `allow_linux_runtime`
  on lift and DBT, with expected native exit 42. No host arbitrary syscall
  passthrough from the DBT.
- MiniVM: owned nested CHIP-8-inspired interpreter and computed display output;
  no external bytecode.

Both engine modes receive the same explicit admission options. These cases
measure a small subset only, not full SIMD, libc, operating-system or external
emulator support. The extended group is optional and measured separately;
there is no inferred speedup before observing its own results.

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
