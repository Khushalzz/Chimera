.global _start
.global send_bytes
.text
_start:
    xor %ebx,%ebx
    xor %ebp,%ebp
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    xor %r15d,%r15d
    mov $2,%edi
    mov (%rsp),%rax
    cmp $2,%rax
    jne .Lexit
    mov 16(%rsp),%rdi
    call encode_tile
    mov %eax,%edi
.Lexit:
    mov $60,%eax
    syscall

send_bytes:
    mov %rsi,%rdx
    mov %rdi,%rsi
    mov $1,%edi
    mov $1,%eax
    syscall
    ret
.section .note.GNU-stack,"",@progbits
