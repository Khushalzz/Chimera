# Experimental runtime DBT (Wave 3)

This opt-in backend runs tiny owned Linux x86-64/AArch64 ELF fixtures after normal typed-IR admission. It lazily compiles each visited typed block with LLVM MCJIT and reuses the native block on subsequent visits. It is not a full QEMU replacement or a dynamic decoder for previously unknown guest code.

## Run

Install the existing optional JIT requirements, then use one of the repository's own admitted benign fixtures:

```sh
python -m pip install -r requirements-jit.txt
python -m chimera plan ./owned-fixture --backend dbt
python -m chimera run ./owned-fixture --backend dbt --trust-input
python -m unittest discover -s tests -p test_dbt.py -v
```

Plan performs parsing and admission without guest execution. Run requires explicit input trust; there is no sandbox, and arbitrary external programs are outside scope. The backend does not invoke GCC, QEMU, or any fallback.

## Initial scope

Supported effects: typed register/defined-mask state, flags, ALU, casts, boolean inversion, and selection. Supported terminators: direct Goto, Branch, Exit, bounded buffered write to stdout/stderr. The write shim reads the existing bounded GuestMemory model; no unrestricted host syscall or guest-to-host pointer conversion occurs. Unsupported load/store, guest stack operations, call/return variants, indirect flow, guest argv, dynamic binaries, and any other effects are rejected before compilation.

Dispatch validates indices against the current block's prevalidated successors. The compiled native function can only address fixed register/flag/scratch slots. Cache and hot counters are per run and exposed in the Python DBTResult. Limits: 512 blocks, at most 1,000,000 block/effect steps, and 4 MiB buffered guest output. Timeout checks are cooperative between blocks and compilations; they are not a hard process-boundary timer. There is no live code mutation or persistent cache.

The test suite compares the independent typed-IR reference with the JIT, checks repeated native block reuse and negative cases, and includes two self-authored ELF byte fixtures. The optional JIT tests skip when llvmlite/native execution is unavailable; skipped tests are not verification. This document states implementation scope rather than measured throughput or arbitrary-binary compatibility.
