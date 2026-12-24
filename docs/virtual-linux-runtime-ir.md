# Virtual Linux runtime IR (experimental)

The appended Program.linux_runtime boolean defaults False after all vector
fields. Existing IR and frontends remain unchanged. Enabled programs may use
FSLoad(out, disp), with a signed 64-bit displacement and scalar width
8/16/32/64, and three typed services:
- arch_prctl(command, arg) for virtual SET_FS/GET_FS only
- set_tid_address(pointer) for a fixed fixture TID, no exit side effects
- mmap_anon(addr,len,prot,flags,fd,offset) for exact 0/RW/PRIVATE|ANONYMOUS/-1/0
  arguments, positive bounded length and page rounding.

One shared GuestMemory owns static mappings, synthetic stack and dynamically
allocated zero-filled RW regions in a fixed 16 MiB arena. Total cap 64 MiB,
no overlap, monotonic addresses, no unmap, no executable mappings, no host
mmap or other syscall, no pointer casts. Invalid contract arguments return
negative errno; malformed FS access raises a deterministic model fault.
GET_FS writes through the same transactional store callback as scalar stores
and virtual stdin, preserving synthetic stack initialized-byte tracking.
Existing virtual stdin still requires explicit bytes. Reference runtime
state is fresh for each evaluate invocation. The [opt-in C runtime lowering](virtual-linux-runtime-aot.md)
now implements this contract for libc-linked AOT. Freestanding C and native DBT
still explicitly reject linux_runtime programs.

An owned future assembly fixture (not admitted by any changed lifter here)
would execute explicit mmap(0,4096,3,0x22,-1,0), store 42 at returned guest
address, virtual arch_prctl(ARCH_SET_FS,address), load %fs:0, and exit42.
It would separately test GET_FS to a guest writable slot and set_tid_address
to a guest writable pointer. No real host TLS operation is needed to test
the reference model. The typed IR fixture already models those actions,
checks deterministic repeated evaluation, negative service results,
stack write definedness through GET_FS, legacy gating, C runtime source admission and freestanding/DBT refusal.

No x86 decoder changes, PT_TLS execution admission, musl TCB, threading,
filesystem, signals, dynamic linking or full libc claim. A future frontend
must explicitly admit only supported exact x86 syscall numbers/forms and
use this schema; native backends require equivalent implementations first.
