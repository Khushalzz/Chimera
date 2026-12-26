# Opt-in whole-guest v128 DBT lowering

The frozen typed vector IR is now supported by the native block JIT for explicit,
trusted Programs when the caller passes `allow_vectors=True` to
`chimera.dbt.execute`. Default DBT admission, existing scalar layouts,
CLI selection, guest frontend scope and SMT support are unchanged. Both run-local
MCJIT modes use the same lowering. No new vector instructions are admitted.

Vector register state uses two uint64 words and a whole-vector defined marker.
The words encode guest little-endian bytes explicitly, independent of the LLVM
host's byte order. Native v128 SSA uses LLVM <16 x i8> values, with constant
shuffle masks for the three approved lane rearrangements, integer byte
insertion/extraction and low32 zero-extension for MOVD. The code does not use a
guest address as a host pointer, vector loads of native guest memory, or
uninitialized LLVM lanes.

Vector memory callbacks receive only a checked 64-bit guest address, declared
alignment and two value words for stores. Every access is exactly 16 bytes;
GuestMemory validates the entire range and permission before a write, and the
same synthetic stack definedness rules as scalar memory apply. One successful
callback counts as one memory operation. Failed loads never advance the native
block; failed stores cannot partly modify a guest mapping. Callback scratch
and vector slots belong to the run-local GuestState, and compiled blocks and
callback pointers are released with the existing engine lifetime.

Named undefined-state messages for mixed programs use trusted static guard
tokens and internal state slots. Scalar-only DBT behavior and callback signature
remain unchanged. Reference/AOT/DBT fault *messages* and output are compared;
fault step counts are not, since DBT precharges each block while reference
counts executed effects individually.

Validation:

    python -m unittest discover -s tests -p test_whole_ir_vector_dbt.py -v

Includes explicit opt-in refusal, all vector ops and 256 selectors in both
engine modes; byte-address/permission/alignment/definedness faults, scalar-stack
interop, repeated hot blocks, isolated register layouts and memory scratch,
native AOT/reference/DBT comparisons, and inspection of LLVM for the shuffle
operation without guest-pointer casts. This branch does not assert test passes,
host SIMD instruction choice, speedup, full libc support, AVX/NEON, broader
ELF compatibility, vector ABI clobbers or vector SMT proofs.
