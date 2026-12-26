# Reflected CRC byte idiom foundation

The project can distinguish the two common reflected CRC-32 algorithms and
check the semantic eligibility of a one-byte hardware primitive. This is
not a whole-program loop matcher or a performance claim.

| Contract | Reflected polynomial | Standard seed and final XOR |
|---|---|---|
| CRC-32/IEEE | 0xEDB88320 | 0xFFFFFFFF / 0xFFFFFFFF |
| CRC-32C/Castagnoli | 0x82F63B78 | 0xFFFFFFFF / 0xFFFFFFFF |

The byte step accepts raw uint32 state and a uint8 input. Seed and final XOR
are explicit caller operations. Input is the increasing-address single-byte
stream; multi-byte operands, implicit finalization, reverse ordering, other
polynomials and non-reflected CRCs are not admitted. Custom seed and final XOR
remain valid only as explicit wrappers of the same raw step.

The x86 SSE4.2 CRC32 instruction uses Castagnoli, NOT IEEE. The candidate
selector rejects IEEE-to-x86 substitution. AArch64 has distinct CRC32B (IEEE)
and CRC32CB (Castagnoli) forms. Candidate selection identifies a required
feature but does not prove runtime capability.

## Mathematical proof and independent checks

The table is generated as 256 GF(2) linear combinations of eight basis
constants. A separate Z3 verifier asks whether the actual table lookup and
shift disagree with an independently encoded bit recurrence for any 32-bit
raw state and 8-bit input. Only UNSAT of inequality counts as a proof;
SAT returns counterexample inputs; unavailable Z3 or timeout is not proof.
This formula proof does not prove compiler intrinsic or silicon semantics.

Tests cover all 256 table constants, 2,048 deterministic random raw inputs
per polynomial, standard vector "123456789", explicit seed/finalization,
Python zlib as independent IEEE oracle, and all key admission rejections.

## Owned extension instruction oracle

The tiny C fixture is compiled to genuine target object code. On native
x86-64, global compiler flags use baseline x86-64 with SSE4.2 disabled;
only the owned CRC32C-byte function has the SSE4.2 target attribute.
A baseline driver checks __builtin_cpu_supports("sse4.2") before calling it.

On AArch64, a separate function translation unit is compiled with
-march=armv8-a+crc and requires __ARM_FEATURE_CRC32. The driver separately
uses baseline -march=armv8-a and checks Linux AT_HWCAP bit 7 (HWCAP_CRC32);
unsupported runtime features return status 77 without calling the CRC
function. Linux UAPI defines HWCAP_CRC32 in arch/arm64/include/uapi/asm/hwcap.h.
Capstone inspects the actual executable sections of the owned emitted
ELF objects and checks CRC32 byte instructions (x86) or both CRC32B and
CRC32CB (AArch64) before execution tests. The linked static ELF architecture
is checked independently.

The native x86 fixture compares 1,024 raw byte steps with both Python
implementations. AArch64 comparison checks both polynomials on 1,024 raw
inputs if the target toolchain and runtime are available. Physical ARM
hardware is not required for an emulated correctness test; QEMU-user
execution is clearly not native hardware performance. Missing runtime
features, compiler backend, Z3, Capstone or target emulator cause explicit
skips or unsupported results; no invented proof or performance numbers.

Run from repository root:

    python -m unittest discover -s tests -p test_crc_contract.py -v

No test execution or hardware availability has been measured by the branch
author; root integration must attach actual test evidence before claiming
validated execution. No arbitrary guest instruction sequences, crypto
cracking, multi-byte hardware CRC lowering or automatic optimization is
introduced.
