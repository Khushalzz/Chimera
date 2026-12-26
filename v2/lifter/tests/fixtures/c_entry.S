.global _start
.extern workload
.text
_start:
    xor %ebx,%ebx
    xor %ebp,%ebp
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    xor %r15d,%r15d
    call workload
    mov %eax,%edi
    mov $60,%eax
    syscall
.section .note.GNU-stack,"",@progbits
