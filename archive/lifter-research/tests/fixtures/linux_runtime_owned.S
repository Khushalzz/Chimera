/* Owned, freestanding single-process fixture. No libc or inherited TLS use. */
.global _start
.text
_start:
    xor %edi,%edi
    mov $4096,%esi
    mov $3,%edx
    mov $0x22,%r10d
    mov $-1,%r8
    xor %r9d,%r9d
    mov $9,%eax
    syscall
    test %rax,%rax
    js fail
    mov %rax,%rbx
    movq $42,(%rbx)
    lea 8(%rbx),%r12
    mov %r12,%rsi
    mov $0x1002,%edi
    mov $158,%eax
    syscall
    test %rax,%rax
    jne fail
    lea 16(%rbx),%rsi
    mov $0x1003,%edi
    mov $158,%eax
    syscall
    test %rax,%rax
    jne fail
    mov 16(%rbx),%rax
    cmp %r12,%rax
    jne fail
    lea 24(%rbx),%rdi
    mov $218,%eax
    syscall
    cmp $0,%rax
    jle fail
    mov %fs:-8,%rdi
    mov $60,%eax
    syscall
fail:
    mov $99,%edi
    mov $60,%eax
    syscall
.section .note.GNU-stack,"",@progbits
