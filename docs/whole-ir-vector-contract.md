# Whole-guest v128 IR contract (reference-only)

This branch freezes an explicit vector extension without extending the
scalar Ty union, Value/Const types, RegDecl, or native lowering contracts.

Program's original seven positional fields are unchanged. Two optional
fields are appended:

- vector_registers: tuple of VRegDecl(name), at most 32 names, distinct
  from scalar register names.
- initial_vectors: tuple of (name, bytes-of-length-16 or None).
  Missing and None entries mean undefined whole-vector state.

VValue(id) represents a block-local immutable 128-bit byte value with a
separate identifier namespace from scalar SSA values. Names and values
cannot be mixed with scalar atoms. There are no partially defined vectors.

| Effect | Contract |
|---|---|
| VReadReg(out, reg) | Read defined vector state; fault if undefined |
| VWriteReg(reg, src) | Store full v128 state, or mark undefined with None |
| VConst(out, data) | Exactly 16 immutable bytes |
| VMovD(out, src) | Read typed scalar u32; little-endian low four bytes, high twelve zero |
| VUnpackLo8(out, lhs, rhs) | Interleave low eight bytes of each input |
| VShuffleLo16(out, src, imm8) | Four low 16-bit selections, copy source high eight bytes |
| VShuffle32(out, src, imm8) | Select four dword lanes from source |
| VLoad(out, addr, alignment) | Read exactly 16 checked guest bytes; alignment 1 or 16 |
| VStore(addr, src, alignment) | Write exactly 16 checked guest bytes; alignment 1 or 16 |

An admitted frontend must explicitly ReadReg of the low typed u32 for
legacy MOVD; unknown high scalar bits do not matter, but unknown bits
inside those low 32 must fault. MOVDQU is alignment 1. Aligned vector
forms require 16-byte alignment. Loads and stores use the same bounded
GuestMemory and bytewise synthetic stack definedness as scalar effects;
no host pointers, extra access, truncation or widening. All vector
operations preserve scalar arithmetic flags. Register state crosses
block boundaries only through explicit VReadReg/VWriteReg effects.
Vector SSA values are reset on each block entry.

The reference evaluator uses immutable byte values and independent
byte-slice semantics. It neither decodes SSE2/AArch64 bytes nor executes
host machine code. The original contract froze this state as reference-only. The separate
[whole-IR vector AOT lowering](whole-ir-vector-aot.md) now supports explicit
trusted vector Programs through the libc-linked C backend. The separate [opt-in whole-IR vector DBT lowering](whole-ir-vector-dbt.md)
supports the same trusted explicit Programs. Freestanding C and scalar SMT
vector admission remain unsupported; default DBT still refuses vectors. The scalar
verifier cannot claim equivalence for vector effects; optimizer leaves
unknown vector effects unmodified. Native syscall/calling convention
vector clobbers, partial lanes, broader vector arithmetic/FP, full libc
or AVX/NEON guest admission are not represented here.

Validate with:

    python -m unittest discover -s tests -p test_whole_ir_vector.py -v

Tests exercise explicit undefined-state faults, typed scalar/vector
separation, all 256 shuffle immediates, exact 16-byte memory behavior,
alignment/permission/bounds traps, synthetic stack definedness, scalar
flag preservation and backend refusal. No execution or performance
results are claimed by this branch author.
