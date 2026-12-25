/* Admission-only: precise alias overlaps the saved full-width scalar. */
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    push $5
    lea 8(%rsp),%rbx
    movb $0,(%rbx)
    pop %rcx
    pop %rax
    mov $42,%edi
    syscall
.section .note.GNU-stack,"",@progbits
