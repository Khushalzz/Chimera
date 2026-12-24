.text
.globl _start
_start:
    mov %rsp,%r12
    push %rsp
    pop %rax
    cmp %r12,%rax
    jne bad
    cmp %r12,%rsp
    jne bad
    push %rsp
    pop %rsp
    jne bad
    cmp %r12,%rsp
    jne bad
    push $-1
    pop %rax
    cmp $-1,%rax
    jne bad
    push $-257
    pop %rax
    cmp $-257,%rax
    jne bad
    mov $42,%edi
    mov $60,%eax
    syscall
bad:
    mov $99,%edi
    mov $60,%eax
    syscall
