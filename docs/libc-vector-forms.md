# Narrow legacy SSE2 forms for the libc fill blocker

This standalone v128 reference extension models the four legacy integer
forms encountered in an owned static-musl fill path. It does not extend
whole-guest typed IR, native C lowering, ELF admission or libc support.

| Form | Exact defined-state semantics |
|---|---|
| MOVD xmm,r32 | Read low 32 bits of fully defined canonical GPR; zero upper 96 bits of destination |
| PUNPCKLBW xmm,xmm | Interleave low 8 bytes of old destination and source; discard both high halves |
| PSHUFLW xmm,xmm,imm8 | Select each of four low 16-bit words using its 2-bit selector; copy source high 64 bits unchanged |
| PSHUFD xmm,xmm,imm8 | Select four full 32-bit lanes from source; replace all destination bits |

The existing bounded MOVDQU base-only store writes the resulting 16 bytes.
Register names in the GPR map remain canonical 64-bit names even though
MOVD consumes only their low 32 bits. No undefined source is inferred
from the hardware's behavior. The admitted scalar model requires a
fully known canonical GPR because it does not track individual known bits.

Immediate shuffle forms explicitly require literal uint8 selectors.
MMX, AVX/VEX, wider scalar MOVQ, memory-source shuffles, offsets/indexing,
partial undefined guest values and unsupported instruction forms remain
rejected. The earlier two-buffer C backend deliberately does not lower
these new forms yet.

## Validation matrix

- Every shuffle selector 0–255 for both PSHUFLW and PSHUFD,
  including different source/destination and source high-half preservation.
- Distinct source unpack and self-unpack, MOVD's zero upper lanes,
  undefined-state and unsupported-form rejection.
- Optional Z3 proof that the precise self-unpack/shuflw-0/shufd-0x44
  sequence broadcasts the low input byte for every arbitrary 32-bit input.
  Only UNSAT of inequality counts as proof.
- Independently assembled owned x86-64 SysV routine performs the same
  fill pattern with EDI instead of ECX as its scalar argument. Test extracts
  and decodes the assembler's actual instruction bytes before plain RET,
  then compares the typed reference with native x86 execution for 256
  fill bytes (4,096 output bytes), varying higher input bits.

Run from repository root:

    python -m unittest discover -s tests -p test_libc_vector_forms.py -v

This branch author has not executed the new test suite, so results are
not yet measured. Missing Capstone/Z3/native compiler capabilities are
explicit skip conditions. No arbitrary libc binaries or unknown code
are executed. Full guest lowering and broader addressing remain subsequent
integration work.
