# Candidate bounded standalone libc (unverified branch)

This is an original small C library linked into an original guest executable, **not** a translator-side host shim. It intentionally is not ABI-compatible with existing musl or glibc binaries. The existing repository-owned argc/stdio and allocator C fixture sources are unchanged.

Only four independent reusable aligned slots of at most 256 bytes, valid/non-null frees, strcmp/strlen, fputs/puts and literal printf/fprintf formats consuming %d, %u, %s and %% are supported. Strings/format traversal is limited to 1024 bytes by output routines. No floating point, host file access, dynamic linking, terminal controls, threading, arbitrary binary support, or native musl compatibility.

Build original owned binaries using the existing C fixtures and actual separate shim:

```sh
D="$(mktemp -d)"
for n in argv_stdio libc_alloc; do
  gcc -O1 -ffreestanding -fno-builtin -fno-stack-protector -fno-pie \
    -mno-sse -mno-mmx -fno-jump-tables -fno-optimize-sibling-calls \
    -fno-asynchronous-unwind-tables -nostdlib -static -no-pie \
    -Wl,--build-id=none,-s examples/minilibc/entry.S examples/minilibc/minilibc.c \
    "tests/fixtures/$n.c" -o "$D/$n"
done
"$D/argv_stdio" "hello world" --literal
"$D/libc_alloc" x
python -m chimera run "$D/argv_stdio" --backend dbt --guest-entry --linux-runtime --trust-input -- "hello world" --literal
python -m chimera run "$D/libc_alloc" --backend aot --guest-entry --linux-runtime --trust-input -- x
```

Expected argv fixture stdout `argc=3|hello world|--literal\n`, stderr `fixture stderr\n`, status 37; expected alloc stdout `sum=10480 argc=2\n`, empty stderr and status 37. The original native and translated status must actually be checked (37 intentionally nonzero). Try allocator with zero and two extra args: sums differ by 32 per argc. Also independently compile `reuse.c` with identical entry/library and verify capacity, oversize failure, disjoint allocations, and actual reuse. No passed-test or successful admission claim until these commands execute on a writable environment.
