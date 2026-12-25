# Opt-in C AOT virtual Linux runtime

The libc-linked C backend supports typed Programs explicitly declaring
`linux_runtime=True`. This mirrors the reference contract: a zero-initialized
16 MiB bounded arena, page-rounded monotonic allocations, independent
allocation extents even when adjacent, capped total guest mapped bytes
(including execute-only static segments and stack), exact private anonymous
RW mmap only, guest-local synthetic FS and TID registration. No host mapping,
real TLS register access, syscall passthrough or guest-address pointer casts.

A nonmutating resolver checks full ranges and permissions before returning
offsets into owned C arrays. Stack byte definedness is changed only by an
actual write, not SET_FS or set_tid_address. GET_FS stores through the same
checked guest memory path. FSLoad computes signed displacement without
signed overflow or wrapping and rejects out-of-range, unmapped, or forbidden
virtual user accesses before loading. Runtime+vector uses the same resolver
with 16-byte width and explicit alignment. Dynamic allocations remain BSS
until the model maps them; no guest bytes can access unallocated pages.

The runtime path uses exact reference diagnostics for memory/FS/undefined
state faults. The existing non-runtime scalar and vector C paths remain
unchanged. Runtime static image initialized payload retains the 4 MiB emitter
limit; zero-fill mappings may consume the 64 MiB model total cap. Freestanding
runtime and virtual stdin remain unsupported; DBT/SMT and frontend admission
are separate changes. This is not a full Linux userspace or libc ABI.

Validation:

    python -m unittest discover -s tests -p test_virtual_linux_runtime_aot.py -v

Owned typed fixtures compare exact status/stdout/stderr to reference on
x86-64 and AArch64 (QEMU user where needed). Includes mmap+vector fill/store/load
and FS access, GET_FS into initially undefined stack, registration without
writes, signed displacement boundaries, adjacent mappings, arena exhaustion,
total mapped cap including execute-only regions, invalid requests and failed
allocation transaction. Tests authored but not run by this worker; no
performance or complete ELF/libc execution claims.
