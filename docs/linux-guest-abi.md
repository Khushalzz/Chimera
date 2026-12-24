# Linux guest ABI reference model (Wave 3)

This isolated Python module provides deterministic fixture input, synthetic process-entry
stack layout, captured stdout/stderr and bounded anonymous RW guest mappings. It is
**not** a Linux loader, sandbox, general syscall emulator, native AOT integration,
or working libc compatibility path. No guest binary is run by this module.

* Bounded entry stack: 64 KiB maximum, 16-byte aligned SP, argc, NUL-terminated
  argv/envp vectors, AT_NULL; AT_PAGESZ, AT_ENTRY, AT_EXECFN, AT_RANDOM and
  optional validated PHDR metadata. The fixed random bytes are fixture-only,
  not actual entropy. Env and stdin are explicit caller input, never inherited.
* Virtual stdin/stdout/stderr only, up to 4 MiB. Anonymous RW allocations use
  a separate bounded 16 MiB synthetic arena; monotonic mapping addresses, exact
  full-region unmap, no host maps, no arbitrary descriptor accesses.
* Negative return values model errors, not complete Linux syscall semantics.
  No executable maps, MAP_FIXED, file-backed mappings, protection changes,
  partial unmap, filesystem access, networking, ioctls, fork, or threads.

## Required integration milestones

1. Preserve ELF program header metadata only when file-backed/readable; the
   existing strict ELF parser rejects PT_TLS. Add explicit stack initialization
   payload and initial SP to the whole-guest IR with validator checks for exact
   initialized interval, stack bounds, and memory budget. Initialize only the
   recorded payload in both reference and C backends; keep existing empty
   synthetic stack default unchanged.
2. Admit only independently verified scalar instructions needed by the owned
   startup fixture. Start with a freestanding argc/argv/auxv inspection fixture
   and explicit read/write/exit using synthetic input and captured output.
3. For an owned static musl argv/printf/malloc fixture, record its native syscall
   and instruction trace first. A future single-thread TLS contract must retain
   bounded PT_TLS metadata, set a synthetic thread pointer, and model explicit
   checked segment-relative loads rather than accessing host FS/GS. Add only
   observed virtual allocator/services (possibly brk, mmap, munmap, writev);
   unsupported flags, methods or syscalls must fail closed. Do not silently
   return success for initialization, protection or thread operations.
4. Test reference and both translated targets independently against native
   fixture output/exit status. Real static musl can depend on instruction,
   indirect control flow, TLS and libc internals not admitted by current lifters.
   Passing Python unit tests does not establish any musl compatibility.

The test command is `python -m unittest discover -s tests -p 'test_linux_guest_abi.py' -v`.
No performance claims.
