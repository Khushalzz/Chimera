/* Admission-only negative: a partial write invalidates the saved full value. */
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    call clobber
    movb $0,(%rsp)
    pop %rax
    mov $42,%edi
    syscall
clobber:
    xor %eax,%eax
    ret
.section .note.GNU-stack,"",@progbits
