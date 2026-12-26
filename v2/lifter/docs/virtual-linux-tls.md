# Virtual Linux TLS fixture service

Standalone model; not integrated into frontend, IR, C AOT, DBT or syscalls.
It does not admit any new ELF, create a libc TCB, execute code or access the
host's TLS registers. Only synthetic GuestMemory is accepted.

The model is based on Linux's [FS/GS documentation](https://github.com/torvalds/linux/blob/master/Documentation/arch/x86/x86_64/fsgs.rst)
and [arch_prctl](https://man7.org/linux/man-pages/man2/arch_prctl.2.html) /
[set_tid_address](https://man7.org/linux/man-pages/man2/set_tid_address.2.html)
contracts, constrained to a single fixture thread.

- template_segment(metadata, dest) consumes PT_TLS inspection fields
  (including exact bytes), validates extent/alignment and returns an RW
  Segment descriptor. GuestMemory zero-fills the tail. Placement is explicit,
  the usual overlap checks apply, and this is not a musl TLS layout or TCB.
- ARCH_SET_FS is guest-only, with zero clearing the model base and nonzero
  addresses restricted to readable synthetic memory in the low 47-bit range.
  ARCH_GET_FS stores the 64-bit little-endian guest base into an approved
  writable guest range. Unsupported commands return -EINVAL; inaccessible
  ranges return -EFAULT without modifying state.
- read_fs checks a signed 64-bit offset, scalar access width, checked
  non-wrapping addition, guest VA bounds and readable permissions. No host
  pointer is formed; no implicit memory allocation or mapping.
- set_tid_address validates the optional nonzero writable 4-byte guest
  range, stores the registration and returns fixed fixture TID 1. Linux
  may defer pointer validation until thread exit; this bounded model is
  deliberately stricter. Registration performs no memory write. No real
  thread IDs, exit clearing, futex wake, signals or threading semantics.

A future backend must preserve synthetic stack definedness and explicitly
model syscall arguments/results using this equivalent bounded contract;
it cannot simply call host arch_prctl or set_tid_address. Tests exercise
template bytes/zero-fill, FS read, unsupported and malformed accesses,
read-only GET destination, and deterministic TID registration. No libc
compatibility claim.
