# Opt-in C AOT virtual stdio services

The runtime-enabled C emitter admits the exact four typed services from the
virtual Linux stdio contract. No changes to the existing scalar/vector
non-runtime or freestanding admission, no host filesystem access, no host
poll/open/ioctl/writev, no guest address interpreted as a host pointer.

- `poll_stdio`: exactly three records, timeout zero, ordered fd 0/1/2 and
  no events. Validate the whole writable table and all three readable
  six-byte input fields before checking their stack definedness. Snapshot
  and validate first six bytes per record; only then commit all 24 bytes
  with revents zero. Original data remains unchanged on failure.
- `open_denied`: deterministic EACCES, ignores path/flags/mode.
- `ioctl_nontty`: deterministic EBADF/EINVAL/ENOTTY for stdio-only
  TIOCGWINSZ request, never reads argument memory.
- `writev_stdio`: fd 1 or 2, at most 16 LE64 iovecs, aggregate length
  capped at 4 MiB, full table and every nonzero payload's range and
  definedness validated before output. Zero count/zero-length entries do
  not dereference their pointer. Guest bytes copied to bounded immutable
  snapshot, shared output cap checked without overflow. Only permitted
  streams receive output through ordinary C fwrite and immediate flush.
  Failed virtual calls never append an earlier valid buffer.

All memory access uses existing checked guest backing arrays and stack
known-byte model. No additional Linux services or ELF admission implied.

Run:

    python -m unittest discover -s tests -p test_virtual_linux_stdio_aot.py -v

Owned typed fixtures compare complete status/stdout/stderr to reference
and explicit byte/error oracles on x86-64 and AArch64 (QEMU-user if
needed). Include later invalid iovec, range-vs-undefined precedence, table
boundaries, overlap/duplicates, aggregate and shared cap, output-only stack
revents and failed poll transaction. Test execution pending root; no
performance or whole-libc support claims.
