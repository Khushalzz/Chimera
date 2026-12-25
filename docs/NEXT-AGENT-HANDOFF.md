# CHIMERA application translation — handoff

## What the project is

CHIMERA consumes compiled guest ELF machine code, not C source. It decodes
admitted x86-64 and restricted AArch64 instructions into typed guest IR,
then executes IR, emits C compiled to target machine code, or lazily JITs
admitted IR blocks via LLVM. The runtime uses bounded virtual guest
memory and explicit modeled Linux services, not a host-pointer/syscall
passthrough. Only trusted, source-owned or vetted licensed programs were
used in verification. This is not a sandbox for unknown executables.

## Concrete verified examples

- VirtuMera: original variable-move terminal puzzle; actual binary-only
  x86 -> x86/AArch64/RV64; separate original AArch64 -> native x86.
- MiniVM: small original bytecode interpreter with computed frames.
- ByteSort: variable ASCII input, real sort/deduplicate, six input cases.
- COBS: pinned unchanged MIT upstream packet encoder/decoder, real
  roundtrip, independent framing oracle, up to 512-byte input.
- QOI: pinned unchanged MIT upstream image encoder, three variable
  8x8 RGBA inputs and 18 exact decoded-image comparisons.
- CSVStat: separate C app and parsing library; ten cases, count/min/max/
  sum/floor-average.
- Mini-libc: unchanged original argv/stdio and malloc/free C sources
  separately linked to an original bounded C library, plus independent
  allocator reuse fixture. Ref/native/AOT three targets exact; DBT reuse
  passes, argv/alloc exceed existing 512-block DBT limit.

See [application audit 1](sprint-application-1.md), [application audit 2](sprint-application-2.md)
and [application audit 3](sprint-application-3.md). Foreign execution is
through QEMU-user as an oracle, never a translator success fallback.
Physical ARM hardware verification has not occurred.

## Start here

```sh
python -m pip install -r requirements.txt -r requirements-cross.txt -r requirements-jit.txt -r requirements-verify.txt
python -m unittest discover -s tests -v
python scripts/verify_bytesort.py --out bytesort-build
python -m scripts.build_cobs --out cobs-build --hex 11220033ff
python -m scripts.build_qoi --out qoi-build
python scripts/verify_csvstat.py --out csvstat-build
python scripts/verify_minilibc.py --out minilibc-build
```

Use fresh output dirs, x86-64 Linux, GCC/binutils, pinned Zig or supported
cross-compiler and QEMU-user. The examples are actual working software
slices, not evidence of arbitrary commercial application compatibility.

## Next hard milestone, not optional test-churn

Obtain real unmodified static musl application translation with exact
stdout, stderr, exit, ELF header and independent native oracle.
`scripts/probe_libc_string.py --out libc-string-build` builds a simple
genuine musl app and records first admission rejection without executing
an unsupported guest. `scripts/probe_libc_owned.py` covers the fixed
argv/stdio and malloc/free probes.

Current main's fixed original argv failure is call r14 0x1002acb,
original string fixture is call r14 0x10018ba. Previous measured
diagnosis: known saved R14 target facts disappear on an actual
304-byte stack memset; aligned pointer arithmetic and loop joins lose
alias precision. The standalone alignment patch supports only exact
known residue and scalar/index aliases; loops are not solved. Need a
sound bounded path-sensitive analysis or independent invariant proof
that preserves full write intervals and drops unknown/overlap facts.
Do not assume callee ABI saves, suppress writes, allow arbitrary indirect
target enumeration or remove runtime guards.

A separate Astra High run reported the first small current-musl slice
passed all three targets, another fputs/fputc slice and formatted
printf variant passed x86/ARM; the original argv advanced to deeper
call/jump table work and allocator to BSR. Unfortunately it exhausted
the account allowance before publishing its patch. These are leads,
not recoverable commits or merged proofs. If the actual patch becomes
available from that task, inspect and validate it against main first.

Second milestone: improve native runtime dispatch and coverage, with
verified per-block/resource limits. DBT's current 512-block cap is a
measured limitation on larger guests. Do not simply disable it. For BSR
unknown input, zero leaves destination undefined and only ZF is defined;
conditional definedness must be modeled, or nonzero proven at admission.
Only high-impact changes that enable a real software milestone, not
speculative microbenchmarks.

Ultimate arbitrary Windows EXE/APK/Mach-O, OS APIs, dynamic linking,
threads, full SIMD/FP, GPU compute placement and real hardware performance
remain future work. Do not present the current bounded ELF prototype as
a completed universal emulator.
