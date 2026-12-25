# Whole-guest v128 portable C lowering

The frozen v128 schema is unchanged. The libc-linked C backend now lowers
explicitly constructed trusted vector Programs without a separate machine
instruction decoder or arbitrary guest pointer conversion.

- Vector temporaries are immutable 16-byte struct values with a separate
  identifier namespace. Architectural vector registers are byte structs plus
  explicit fully-defined bits. Cross-block reads check these bits and writes
  can mark the state undefined.
- MOVD uses the typed scalar u32 source, stores its four little-endian bytes
  and zeros the upper twelve. PUNPCKLBW interleaves low eight bytes from two
  values; PSHUFLW selects low words and preserves source high bytes; PSHUFD
  selects all four dword lanes.
- Vector loads/stores access exactly 16 guest bytes, only through checked
  segment or synthetic stack byte arrays. Alignment 1 and 16 are enforced.
  Unmapped ranges, address overflow, permission denial and undefined stack
  bytes fail before access; vector store marks all sixteen stack bytes
  defined. No guest integer is cast to a host pointer.
- Conditional vector-mode code generation leaves scalar-only emitted C
  unchanged. Names and diagnostics identify undefined vector registers and
  undefined low scalar state in mixed programs. Vector memory fault
  diagnostics match the reference evaluator for the admitted fixture cases.

The v128 freestanding bridge, frontend instruction admission, native DBT/JIT
and vector SMT equivalence are still unsupported. This patch is not general
libc or application support. It emits portable byte operations; compiler
SIMD selection is optional and there is no performance claim.

## Differential test matrix

Run from repository root:

    python -m unittest discover -s tests -p test_whole_ir_vector_aot.py -v

The trusted fixtures include a mixed scalar/vector fill and shuffle program,
unaligned byte loads, an aligned stack round trip, vector register state and
scalar flag checks, and every 8-bit shuffle selector in one complete program.
The second program emits 8,192 output bytes. Ten negative cases check exact
fault exit status and diagnostics, including undefined registers, alignment,
range, permission, undefined stack bytes and address overflow.

Both positive programs and all negative cases compile to static native
x86-64 and AArch64 ELF files if those toolchains are available. Each target
execution is compared to independent reference output, stderr and status.
Foreign target execution via QEMU-user is not a physical hardware speed
measurement. Missing target runtimes/compilers are explicit skips.

This branch author has not executed the test suite or measured timings.
