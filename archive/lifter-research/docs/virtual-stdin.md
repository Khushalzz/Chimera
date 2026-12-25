# Explicit virtual stdin (reference/DBT prototype)

The static x86 lifter defaults to write/exit only. An explicit
`lift_x86_image(image, allow_read=True)` admits static syscall number 0
as a typed read service. `evaluate(program, stdin=b'HELLO')` and
`dbt.execute(program, stdin=b'HELLO')` use immutable caller-provided
bytes. No inherited input, host fd reads, paths, syscall forwarding,
networking, or interactive terminal. AOT C rejects read-bearing IR.
CLI, dynamic lifter, and ARM guest support remain unchanged.

The fixture contract is narrower than Linux: fd 0 only, maximum 4 MiB
input and requested count; return -EBADF for other fds, -EINVAL for
oversize count, -EFAULT for invalid actual writable range. EOF or zero
count returns zero without touching memory. Short reads copy the actual
remaining bytes, not the requested byte count. GuestMemory validates the
entire actual destination before writing; a failed write leaves data,
stack definedness and input position unchanged. Results are masked to
the unsigned register width in both backends. This is not full syscall
parity or an arbitrary guest execution sandbox.

Tests use an original assembly echo fixture with native/reference/DBT
output comparison (optional LLVM), and unit tests for bounded,
transactional virtual input. No assertion about libc compatibility.
