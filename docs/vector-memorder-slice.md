# Wave 3: isolated SIMD and memory-order research slice

This branch adds two standalone reference components without expanding the
whole-program ELF admission, guest IR schema, native lowering or optimizer.

## Vector v128 contract

- A V128 is exactly 16 initialized bytes, little-endian. Lane zero is the
  least-significant lane. Absent vector registers are rejected; no aliasing
  with scalar registers or partially defined vector state.
- Wrapping unsigned add/sub at 8, 16, 32 and 64 bits independently per lane.
  AND, OR, XOR operate on the full vector, independently of lane grouping.
- SSE2 exact register forms: PADDB/W/D/Q, PSUBB/W/D/Q, PAND, POR, PXOR.
  MOVDQU/MOVDQA register moves and base-only 16-byte loads/stores. MOVDQA
  must be aligned to 16 bytes; MOVDQU allows unaligned normal memory.
- NEON full V-register ADD/SUB with 16B/8H/4S/2D arrangement, and AND/ORR/EOR
  with 16B arrangement. LDR/STR Q-register base-only normal-memory form,
  no displacement, writeback, indexing or post-index behavior.
- Decode only complete bounded reviewed raw slices via Capstone. Unsupported
  instructions or addressing forms fail closed. Memory is the existing
  bounded GuestMemory byte representation, with permission/range checks.
  No FP, saturation, multiply, predication, widening/narrowing, register
  aliases, undefined-state guessing or real SIMD guest process support.

The evaluator does not execute input machine code. It runs the typed reference
operations. Guest vector instructions do not update arithmetic flags in the
supported subset. Earlier stores remain committed if a later operation faults.

## Mathematical proof scope

The optional Z3 proof compares two independent formulations of lane
operations over arbitrary 128-bit inputs: packed shift/mask/OR arithmetic
versus lane-width extraction, arithmetic and concatenation. Only UNSAT of
their inequality counts as PROVEN_EQUIVALENT. SAT gives input operands;
unknown, missing Z3 and unsupported requests are not proofs. The planned
test matrix checks 23 operation/width combinations plus 5,000 concrete Python
lane comparisons. This is a formula equivalence proof, not an ISA-decoding,
memory-translation, native machine-code or hardware correctness proof.

## Memory-order scope

The bounded abstract sequential-consistency litmus model enumerates all
interleavings preserving each thread's program order. Loads see the latest
store in the abstract schedule; fences remain explicit trace events.
Store-buffering, message-passing and load-buffering tests check the possible
outcomes and explicit fence preservation.

This is a deliberately strong reference model, NOT the x86 TSO or Arm
weak-memory model. A fence label is not a proof of barrier equivalence across
architectures; the current binary translator still rejects threaded/atomic
workloads and does not translate these fence markers. No unsafe host atomics,
fence stripping or speculative reorder are introduced.

## Validation

From repository root, with the project's optional Capstone/Z3 dependencies:

    python -m unittest discover -s tests -p test_vector_memorder.py -v

The raw slices are benign owned vector add/XOR fixtures, decoded but not
host-executed. Tests cover overflow, cross-lane carry avoidance, exact byte
length, alignment, range and permission errors, unsupported forms, SC
enumeration and mathematical proofs. The branch author did not execute tests
or measure performance; validation must be reported after actual test runs.
