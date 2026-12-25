/* Owned regression: only explicit stack restoration preserves a known scalar. */
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    call middle
    pop %rax
    mov $42,%edi
    syscall

middle:
    mov $17,%eax
    push %rax
    call leaf
    pop %rax
    cmp $17,%eax
    jne failed
    ret

leaf:
    xor %eax,%eax
    ret

failed:
    mov $99,%edi
    mov $60,%eax
    syscall

.section .note.GNU-stack,"",@progbits
