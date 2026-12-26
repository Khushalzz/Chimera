.text
.globl _start
_start:
    mov %rsp,%r12
    mov $11,%ebx
    mov $8,%edi
    call outer
    cmp %r12,%rsp
    jne bad
    add %ebx,%edi
    mov $60,%eax
    syscall
bad:
    mov $99,%edi
    mov $60,%eax
    syscall
outer:
    push %rbx
    mov $17,%ebx
    sub $16,%rsp
    mov %rdi,(%rsp)
    mov $5,%edi
    call inner
    mov (%rsp),%rbx
    add %ebx,%edi
    add $16,%rsp
    pop %rbx
    ret
inner:
    push %rdi
    mov $18,%edi
    pop %rax
    add %eax,%edi
    ret
