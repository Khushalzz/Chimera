//! ARM64 implementations of the existing bounded virtual Linux policies.
//! These are guest-local models, not host TLS/VM/file-system passthrough.
pub fn arity(service: &str) -> Option<usize> {
    match service {
        "arch_prctl" | "munmap" => Some(2),
        "set_tid_address" => Some(1),
        "mmap_anon" => Some(6),
        "sched_getaffinity" => Some(3),
        "writev_stdio" | "poll_stdio" | "open_denied" | "ioctl_nontty" | "futex_wait_private" => {
            Some(3)
        }
        _ => None,
    }
}
pub const ARENA_BASE: u64 = 0x0000_6000_0000_0000;
pub const ARENA_SIZE: u64 = 16 * 1024 * 1024;

pub fn helpers() -> &'static str {
    r#"
.service_open_denied:
mov x0, #-13
ret
.service_ioctl_nontty:
cmp x0, #2
b.hi .ioctl_badfd
mov x3, #0x5413
cmp x1, x3
b.ne .ioctl_invalid
mov x0, #-25
ret
.ioctl_badfd:
mov x0, #-9
ret
.ioctl_invalid:
mov x0, #-22
ret
.service_mmap_anon:
cbnz x0, .mmap_invalid
cbnz x5, .mmap_invalid
cmp x2, #3
b.ne .mmap_invalid
cmp x3, #0x22
b.ne .mmap_invalid
cmn x4, #1
b.ne .mmap_invalid
cbz x1, .mmap_invalid
mov x3, #0x1000000
cmp x1, x3
b.hi .mmap_invalid
add x1, x1, #4095
and x1, x1, #-4096
add x4, x28, x1
cmp x4, x3
b.hi .mmap_full
movz x0, #0x6000, lsl #32
add x0, x0, x28
adrp x5, .arena_ends
add x5, x5, :lo12:.arena_ends
lsr x6, x28, #12
lsr x7, x4, #12
.mmap_mark_page:
str w4, [x5, x6, lsl #2]
add x6, x6, #1
cmp x6, x7
b.lo .mmap_mark_page
mov x28, x4
ret
.mmap_invalid:
mov x0, #-22
ret
.mmap_full:
mov x0, #-12
ret
.service_munmap:
// Convert to arena offsets and validate before changing any page.
// Both operands are bounded by 16 MiB before rounding or addition.
movz x3, #0x6000, lsl #32
subs x0, x0, x3
b.lo .mmap_invalid
tst x0, #4095
b.ne .mmap_invalid
mov x3, #0x1000000
cmp x0, x3
b.hs .mmap_invalid
cbz x1, .mmap_invalid
cmp x1, x3
b.hi .mmap_invalid
add x1, x1, #4095
and x1, x1, #-4096
add x2, x0, x1
cmp x2, x3
b.hi .mmap_invalid
adrp x5, .arena_ends
add x5, x5, :lo12:.arena_ends
lsr x6, x0, #12
lsr x7, x2, #12
// Any left fragment must end at the new hole, including accesses
// starting several pages earlier. Stop at a gap or an older allocation.
mov x4, x6
.munmap_trim:
cbz x4, .munmap_clear
sub x4, x4, #1
ldr w3, [x5, x4, lsl #2]
cmp x3, x0
b.ls .munmap_clear
str w0, [x5, x4, lsl #2]
b .munmap_trim
// Holes are valid. Right fragments retain their old exclusive ends.
// Keep the allocation high-water mark x28 monotone.
.munmap_clear:
str wzr, [x5, x6, lsl #2]
add x6, x6, #1
cmp x6, x7
b.lo .munmap_clear
mov x0, #0
ret
.service_arch_prctl:
str x30, [sp, #-16]!
mov x12, x1
mov x3, #0x1002
cmp x0, x3
b.eq .tls_set
mov x3, #0x1003
cmp x0, x3
b.ne .tls_invalid
adds x3, x1, #7
b.cs .tls_fault
lsr x3, x3, #47
cbnz x3, .tls_fault
mov x0, x1
mov x1, #8
bl .map_probe_write
cbz x0, .tls_fault
mov x0, x12
mov x1, #8
bl .map_write
str x26, [x0]
mov x0, #0
b .tls_return
.tls_set:
lsr x3, x12, #47
cbnz x3, .tls_invalid
cbz x12, .tls_commit
mov x0, x12
mov x1, #1
bl .map_probe_read
cbz x0, .tls_fault
.tls_commit:
mov x26, x12
mov x0, #0
b .tls_return
.tls_invalid:
mov x0, #-22
b .tls_return
.tls_fault:
mov x0, #-14
.tls_return:
ldr x30, [sp], #16
ret
.service_set_tid_address:
str x30, [sp, #-16]!
mov x12, x0
adds x3, x0, #3
b.cs .tid_fault
lsr x3, x3, #47
cbnz x3, .tid_fault
cbz x0, .tid_commit
mov x1, #4
bl .map_probe_write
cbz x0, .tid_fault
.tid_commit:
mov x27, x12
mov x0, #1
b .tid_return
.tid_fault:
mov x0, #-14
.tid_return:
ldr x30, [sp], #16
ret
.service_sched_getaffinity:
// Single virtual CPU for the current guest task. The raw syscall returns
// the length of the mask written. Never inspect host scheduling state.
cbnz x0, .affinity_invalid
cmp x1, #8
b.lo .affinity_invalid
tst x1, #7
b.ne .affinity_invalid
str x30, [sp, #-16]!
mov x12, x2
mov x0, x12
mov x1, #8
bl .map_probe_write
cbz x0, .affinity_fault
mov x0, x12
mov x1, #8
bl .map_write
mov x1, #1
str x1, [x0]
mov x0, #8
b .affinity_return
.affinity_fault:
mov x0, #-14
.affinity_return:
ldr x30, [sp], #16
ret
.affinity_invalid:
mov x0, #-22
ret
.service_futex_wait_private:
// Linux argument order: address, FUTEX_WAIT_PRIVATE, expected.
// Only a nonblocking mismatch can complete in the single-thread model.
cmp x1, #128
b.ne .fault
tst x0, #3
b.ne .fault
str x30, [sp, #-16]!
mov w12, w2
mov x1, #4
bl .map_read
ldr w3, [x0]
cmp w3, w12
b.eq .fault
mov x0, #-11
ldr x30, [sp], #16
ret
.service_writev_stdio:
// Validate the whole request before a single host writev. 16 host iovecs
// occupy sp..sp+255. No guest pointer is ever forwarded to the kernel.
cmp x0, #1
b.lo .writev_bad_fd
cmp x0, #2
b.hi .writev_bad_fd
cmp x2, #16
b.hi .writev_bad_count
cbz x2, .writev_empty
sub sp, sp, #272
str x30, [sp, #256]
mov x12, x0
mov x13, x1
lsl x14, x2, #4
mov x0, x13
mov x1, x14
bl .map_probe_read
cbz x0, .writev_fault
mov x0, x13
mov x1, x14
bl .map_read
mov x13, x0
mov x15, #0
mov x16, #0
.writev_sum:
ldr x1, [x13, #8]
adds x15, x15, x1
b.cs .writev_invalid
cmp x15, #0x400000
b.hi .writev_invalid
add x13, x13, #16
add x16, x16, #16
cmp x16, x14
b.lo .writev_sum
sub x13, x13, x14
mov x16, #0
.writev_probe:
add x3, x13, x16
ldp x0, x1, [x3]
cbz x1, .writev_next
bl .map_probe_read
cbz x0, .writev_fault
.writev_next:
add x16, x16, #16
cmp x16, x14
b.lo .writev_probe
mov x16, #0
.writev_map:
add x3, x13, x16
ldp x0, x1, [x3]
cbnz x1, .writev_nonempty
mov x0, #0
b .writev_save
.writev_nonempty:
bl .map_read
.writev_save:
add x3, sp, x16
stp x0, x1, [x3]
add x16, x16, #16
cmp x16, x14
b.lo .writev_map
add x3, x23, x15
cmp x3, #0x400000
b.hi .writev_budget
mov x0, x12
mov x1, sp
lsr x2, x14, #4
mov x8, #66
svc #0
cmp x0, x15
b.ne .fault
add x23, x23, x0
b .writev_return
.writev_fault:
mov x0, #-14
b .writev_return
.writev_invalid:
mov x0, #-22
b .writev_return
.writev_budget:
mov x0, #-12
.writev_return:
ldr x30, [sp, #256]
add sp, sp, #272
ret
.writev_bad_fd:
mov x0, #-9
ret
.writev_bad_count:
mov x0, #-22
ret
.writev_empty:
mov x0, #0
ret
.service_poll_stdio:
str x30, [sp, #-16]!
cmp x1, #3
b.ne .poll_invalid
cbnz x2, .poll_invalid
mov x12, x0
mov x1, #24
bl .map_probe_write
cbz x0, .poll_fault
mov x13, x0
mov x14, #0
.poll_check:
add x0, x12, x14, lsl #3
mov x1, #6
bl .map_poll_read
cbz x0, .poll_fault
ldr w3, [x0]
cmp w3, w14
b.ne .poll_invalid
ldrh w3, [x0, #4]
cbnz w3, .poll_invalid
add x14, x14, #1
cmp x14, #3
b.lo .poll_check
// Validation is complete before any guest write.
mov x0, x12
mov x1, #24
bl .map_write
strh wzr, [x0, #6]
strh wzr, [x0, #14]
strh wzr, [x0, #22]
mov x0, #0
b .poll_return
.poll_fault:
mov x0, #-14
b .poll_return
.poll_invalid:
mov x0, #-22
.poll_return:
ldr x30, [sp], #16
ret
"#
}
