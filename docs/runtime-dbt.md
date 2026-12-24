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

Supported effects: typed register/defined-mask state, flags, ALU, casts, boolean inversion, selection, scalar 1/2/4/8-byte loads/stores, and checked 64-bit guest Push64/Pop64. Supported terminators: direct Goto, Branch, Exit, bounded buffered write to stdout/stderr, statically admitted direct Call/Ret and ARM link-register LinkCall/LinkRet. Native memory effects call host-supplied fixed callback functions that check the existing bounded GuestMemory model (permissions, ranges, little-endian values); guest values never become host pointers or callback addresses. Synthetic stack bytes not specified by the modeled entry stack start undefined, become defined only after checked writes, and fail on undefined reads. Read/write faults exit the block before later effects or output. No unrestricted host syscall occurs. DynamicCall/DynamicRet, recursion outside static admission, indirect flow, guest argv, dynamic binaries, and any other effects are rejected before compilation.

Dispatch validates indices against the current block's prevalidated successors. Native call/return markers are accepted only for the exact current typed terminator. The host checks the guest stack or link register against the immutable static continuation before returning; it never treats a guest return address as a host pointer or dispatch key. Static call contexts are bounded by the existing schema (eight); each context-keyed block has its own cached code while hot counts aggregate visits by guest PC. The compiled native function can only directly address fixed register/flag/scratch slots and invoke the two host-created checked memory callbacks. Cache, hot counters, and successful scalar memory operation counts are per run and exposed in the Python DBTResult. Limits: 512 blocks, at most 1,000,000 block/effect steps, and 4 MiB buffered guest output. Timeout checks are cooperative between blocks and compilations; they are not a hard process-boundary timer. There is no live code mutation or persistent cache.

The test suite compares the independent typed-IR reference with the JIT, checks repeated native block reuse and negative cases, and includes self-authored x86-64 and AArch64 ELF byte fixtures with direct calls, plus negative return/stack tests. The optional JIT tests skip when llvmlite/native execution is unavailable; skipped tests are not verification. This document states implementation scope rather than measured throughput or arbitrary-binary compatibility.

The suite also includes the original freestanding `tests/fixtures/dbt_bitcount.c` with volatile input/output, tested when native Linux x86-64 GCC and the optional JIT backend are available. The fixture performs a runtime scalar bit count (expected exit status 32), not a precomputed output. The test compiles only that repository-authored C source, runs it as a native baseline, and compares with typed reference and DBT. Memory-service counters are expected to be nonzero. This is not a throughput claim.
