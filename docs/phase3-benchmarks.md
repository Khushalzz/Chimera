# Phase 3 inspection benchmarks

Measured on 2026-12-26 UTC on a Debian 13 x86-64 Cloud VM with five visible AMD EPYC 9V74 CPUs, Linux 6.18.64, glibc 2.41, CPython 3.12.14, and a release extension built with Rust 1.101.0 and PyO3 0.30.1 from commit `313f622`. The [raw JSON](../evidence/phase3/inspection-benchmark.json) includes every sample.

```sh
python scripts/benchmark_rust_inspection.py --rustc-version "$(rustc --version)" \
  --output evidence/phase3/inspection-benchmark.json
```

Both backends inspected the same 1 KiB synthetic dynamic ELF and a 32 MiB sparse file with the same ELF content and zero padding. Cold samples launched a fresh Python process for each call and measured both the first inspection after importing the Python entry point and the full subprocess wall time. OS page cache was left intact. Warm samples used one process with a short untimed warmup. Each batch inspected 32 paths, with one large inspection and 31 calls on the small path.

| Workload | Samples per backend | Python median | Rust median |
| --- | ---: | ---: | ---: |
| Cold, small, first inspection | 12 | 2.92 ms | 3.41 ms |
| Cold, large, first inspection | 12 | 3.12 ms | 19.87 ms |
| Cold, small, subprocess wall | 12 | 78.52 ms | 82.60 ms |
| Cold, large, subprocess wall | 12 | 71.76 ms | 94.90 ms |
| Warm, small | 1,000 | 33.47 µs | 31.01 µs |
| Warm, large | 40 | 33.59 µs | 16.85 ms |
| Mixed batch throughput | 40 | 25,802 files/s | 1,714 files/s |
| Cold, large, peak process RSS | 12 | 15.11 MiB | 47.00 MiB |

The small warm case had similar latency on this host. Python's ELF path reads selected ranges, while the Rust path reads the complete bounded file. This accounts for the substantially higher Rust time and peak process RSS on the padded ELF and the lower throughput of the mixed batch. The RSS values come from each cold child and are process high-water marks. They include the interpreter and imports. The two backends' subprocess timings include separate batches of interpreter launches and are sensitive to host load.

The binding measurements used 1,000 warm calls each. The median was 80 ns for an empty Python callable and 270 ns for `core_info_json`, which includes the native call and small JSON serialization. That 270 ns is a proxy for a minimal useful binding call. Inspecting the 1 KiB bytes through the raw Rust JSON API took 2.02 µs. Using the Python Rust wrapper to decode the same response and build a TargetSpec took 16.76 µs. These measurements describe this workload and do not establish general speedups for other formats or real application binaries.
