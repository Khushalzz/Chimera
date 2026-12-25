# Owned static-libc hurdle ledger

Run from the repository root on x86-64 Linux with CHIMERA dependencies and
an already-installed Zig (either `zig` on PATH or Python `ziglang`).

```sh
python scripts/probe_libc_owned.py > owned-libc-report.json
python scripts/probe_libc_owned.py --fixture alloc > owned-libc-alloc-report.json
python -m unittest discover -s tests -p test_owned_libc_probe.py -v
```

The only selectable input is the fixed fixture key (`argv` by default, or
`alloc`). The probe accepts no paths, custom arguments or source code. It
builds the chosen repository-owned source as a statically linked x86-64 musl ELF, in a
temporary directory with local compiler caches and no tool downloads. It
verifies the output ELF machine and static layout, then runs the owned
original with fixed literal arguments. For `argv`, the source is
`tests/fixtures/argv_stdio.c` and the expected native results are:

- stdout: `argc=3|hello world|--literal\n`
- stderr: `fixture stderr\n`
- process exit status: 37

For `alloc`, the source is `tests/fixtures/libc_alloc.c`. It allocates 32
unsigned elements with `malloc`, fills `i*i+argc` using volatile accesses,
sums the array and frees it. Compiler flags also disable builtin malloc/free
optimization. With the fixed argument `x`, its expected native result is
stdout `sum=10480 argc=2\n`, empty stderr and exit status 37. The actual
allocator-related syscalls depend on the installed musl/toolchain; the optional
QEMU observation records them rather than hardcoding an expected trace.

If installed, QEMU user-mode x86-64 runs the same freshly built fixture twice,
once for exact output/status comparison and once with `-strace`. The latter
reports QEMU's syscall observations, including unknown syscall numbers, in
order, including each matching raw trace line and PID. It is **not** a native kernel trace and does not establish CHIMERA's static reachability. Guest stderr and QEMU trace stderr
share the same stream during tracing; the separate plain run checks stderr.
No ptrace or privilege escalation is used. QEMU is only an optional oracle
here, never a fallback for CHIMERA.

Finally the script tries CHIMERA's explicit Linux entry-stack admission,
both with and without the opt-in vector path. If supported by the installed
CHIMERA version, it also tries the explicit vector + Linux-runtime profile
(`allow_vector=True, allow_linux_runtime=True`). Each profile records only
the first actual unsupported/rejected reason or `admitted_not_executed`. A
successful lift is not a successful translation or libc compatibility test.
The script never executes a CHIMERA guest, and never probes arbitrary
binaries. A completed report with a rejected lift is a useful hurdle ledger,
not a failed native reference and not evidence of full libc support.

Report schema 1 records the fixture and generated binary SHA-256 and size,
compiler version/flags, exact hex stdout/stderr and exit status, optional
oracle status/trace, and static admission profile results. Build/dependency
errors emit a JSON error report and script exit 2, while a completed
observation returns 0. Temporary executable and compiler caches are removed
on completion.
