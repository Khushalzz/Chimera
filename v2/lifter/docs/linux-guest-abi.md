# Linux guest ABI reference model (Wave 3)

This Python module provides deterministic fixture input, synthetic process-entry
stack layout, captured stdout/stderr and bounded anonymous RW guest mappings. It is
**not** a Linux loader, sandbox, general syscall emulator, or working libc compatibility path. An opt-in Python API bridges the stack payload into the existing x86 static AOT path for owned fixtures. The virtual I/O and allocation model is still isolated.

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

## Opt-in entry integration

`lift_x86_process(load_elf(path), (b'owned', b'hello'))` returns a validated IR program embedding explicit argument bytes at translation time. It does not forward host arguments or environment variables. It preserves the old lifter and CLI defaults; only the existing Linux write/exit shim is available in translated code, and the freestanding output bridge rejects initialized stacks. The entry stack is initialized at its top, below which reads still fault until written. A native-vs-reference-vs-generated-C test uses a benign owned `_start` assembly fixture that checks argc and writes argv[1].

## Remaining milestones

1. Preserve ELF program header metadata only when file-backed/readable; the existing strict ELF parser rejects PT_TLS. AT_PHDR is not emitted by the integrated wrapper yet. The Stack.initial IR field now defaults to empty bytes and is bounded to at most min(stack size,64 KiB).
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
