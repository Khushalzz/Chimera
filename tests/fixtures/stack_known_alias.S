/* Admission-only negative: an alias write cannot retain the earlier stack fact. */
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    call clobber
    mov %rsp,%rbx
    movq $0,(%rbx)
    pop %rax
    mov $42,%edi
    syscall
clobber:
    xor %eax,%eax
    ret
.section .note.GNU-stack,"",@progbits
