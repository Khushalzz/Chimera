//! ARM64 implementations of the existing bounded virtual Linux policies.
//! These are guest-local models, not host TLS/VM/file-system passthrough.
pub fn arity(service: &str) -> Option<usize> {
    match service {
        "arch_prctl" => Some(2),
        "set_tid_address" => Some(1),
        "mmap_anon" => Some(6),
        "poll_stdio" | "open_denied" | "ioctl_nontty" | "futex_wait_private" => Some(3),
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
mov x28, x4
ret
.mmap_invalid:
mov x0, #-22
ret
.mmap_full:
mov x0, #-12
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
lsr x3, x1, #47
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
lsr x3, x0, #47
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
.service_futex_wait_private:
str x30, [sp, #-16]!
cmp x0, #128
b.ne .futex_invalid
cbnz x2, .futex_invalid
mov x4, x1
mov x1, #4
bl .map_probe_read
cbz x0, .futex_fault
ldr w3, [x0]
cmp w3, w4
b.ne .futex_eagain
// A matching wait would block forever in the admitted single-thread model.
b .fault
.futex_eagain:
mov x0, #-11
b .futex_return
.futex_invalid:
mov x0, #-22
b .futex_return
.futex_fault:
mov x0, #-14
.futex_return:
ldr x30, [sp], #16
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
