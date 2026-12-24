/* Owned regression: a proved scratch alias survives a stack-depth change
 * without overlapping the saved syscall-number slot. */
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    push $5
    mov %rsp,%rbx
    lea 0(%rbx),%r13
    push $9
    movq $17,(%r13)
    pop %rcx
    pop %rdx
    cmp $17,%rdx
    jne failed
    pop %rax
    mov $42,%edi
    syscall
failed:
    mov $99,%edi
    mov $60,%eax
    syscall
.section .note.GNU-stack,"",@progbits
