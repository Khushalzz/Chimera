/* Admission-only: indexed addressing is outside the narrow alias proof. */
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    push $5
    mov $8,%ecx
    lea (%rsp,%rcx),%rbx
    movq $0,(%rbx)
    pop %rcx
    pop %rax
    mov $42,%edi
    syscall
.section .note.GNU-stack,"",@progbits
