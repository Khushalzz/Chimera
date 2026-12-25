/* Owned x86-64 Linux startup and stdout/stderr-only write helper.
   This is the original guest's libc startup, not a host translator shim. */
.global _start
.global mini_write
.extern main
.section .text
_start:
    xor %ebx,%ebx
    xor %ebp,%ebp
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    xor %r15d,%r15d
    mov (%rsp),%rdi
    lea 8(%rsp),%rsi
    call main
    mov %eax,%edi
    mov $60,%eax
    syscall
mini_write:
    mov $1,%eax
    syscall
    ret
.section .note.GNU-stack,"",@progbits
