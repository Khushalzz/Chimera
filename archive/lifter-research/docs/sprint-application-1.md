# Application sprint — first integration

Base b52887d92e8056c273e034ab2e0a67e876ec40ad (365 tests).
Full suite: 368 passed, zero skips, 189.058 seconds.

ByteSort is an original bounded variable-input utility, not a precomputed
answer. Six inputs (7, 0, 4, 64, 65, and 13 bytes) matched an independent
Python oracle across native execution, IR, actual CLI AOT, and both native
DBT modes. Two inputs additionally emitted and executed all three target
ELFs (x86-64, AArch64, RV64), six checks. QEMU-user is only a foreign ELF
execution oracle. The 65-byte and nonprintable cases correctly returned 2.

Exact opt-in legacy register-only SSE2 PAND/POR uses typed IR with full
defined inputs and leaves scalar flags unchanged. Both focused tests passed
in 28.205 seconds, with native, reference, both DBT engines and all three
AOT targets matching. Memory/VEX/MMX/malformed and default forms reject.

AArch64 unsigned-immediate LDRH/STRH now uses the existing checked memory
operations. The real ARM fixture writes at offsets 0, 2, and 8190, reads
the high offset with zero extension, verifies base preservation and emits
34 12 ef be, exit 42. Native x86 and RV64 translations matched the original
QEMU ARM execution in the full suite. Signed/indexed/writeback forms and
cross-boundary/readonly writes remain rejected or fault as appropriate.

No claim of arbitrary apps, physical ARM speed, or full libc.
