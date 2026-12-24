# Fixed-buffer native vector C lowering

The earlier v128 reference slice now has a separate C emitter. It does not
modify full-guest IR or admit vector ELF instructions.

The generated ABI is:

    int chimera_slice(const unsigned char *a, size_t a_len,
                      const unsigned char *b, size_t b_len,
                      unsigned char *out, size_t out_len);

The caller owns two 16-byte inputs and one 16-byte output. Null pointers or
lengths other than 16 produce an explicit nonzero return without access.
Non-null pointer validity is the caller's responsibility. All operations are
bounded to local vectors and fixed buffers, with one terminal output store;
there is no arbitrary guest memory address translation or host atomics.

Source registers map to the fixed SysV x86-64 buffer bases rdi/rsi/rdx, or
AArch64 x0/x1/x2. The emitter rejects undefined vector input registers,
mixed source ISA, loads from output, stores to input, nonterminal stores,
missing output store and aligned-memory forms which would require extra
ABI alignment guarantees.

Two C implementations:

- scalar: unsigned 64-bit lane arithmetic and explicit little-endian byte
  assembly/extraction; all arithmetic wraps independently per lane.
- vector: GCC/Clang 16-byte vector_size types with unsigned element widths
  8/16/32/64. Bitwise grouping is independent. memcpy avoids unaligned
  typed pointer accesses. This mode requires little-endian targets and
  compiler support for vector extensions.

Compiled machine code is genuinely target ELF output, but actual SIMD
instruction selection must be inspected in disassembly before claiming
hardware vectorization. QEMU-user execution is not a measurement or proof
of native ARM hardware performance.

## Independent differential fixtures

Two owned x86-64 assembly functions are assembled with GNU as. The object
.text bytes are extracted and the terminal plain ret is excluded from the
bounded slice decoder. The original function is independently linked and
executed on native x86-64 as reference. One fixture loads/adds/XORs/stores
16 bytes; the second exercises all four integer lane widths and bitwise
operations. A NEON-text checksum slice is compared to the same first native
SSE2 oracle.

The driver tests 64 deterministic input pairs per fixture, writes every
16-byte result to stdout, checks invalid lengths/null handling and verifies
output/input aliasing on the generated C path. The harness checks reference
evaluation, x86 native scalar/vector C, and AArch64 scalar/vector C under
QEMU-user when available. Target ELF architecture is checked independently.

Run from repository root:

    python -m unittest discover -s tests -p test_vector_c.py -v

The test matrix has four generated target/mode combinations, three slice
cases per combination and 64 full-vector comparisons per case if all target
compilers and emulators are available. Missing dependencies produce explicit
skips. The branch author has not executed this new matrix; no measured
results are claimed in this document.
