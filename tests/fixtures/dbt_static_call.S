/* Original direct-call and guest stack fixture for DBT. */
.text
.global _start
_start:
    xor %ebx,%ebx
    mov $40,%edi
    call leaf
    mov $60,%eax
    syscall
leaf:
    push %rbx
    mov $2,%ebx
    add %ebx,%edi
    pop %rbx
    ret
