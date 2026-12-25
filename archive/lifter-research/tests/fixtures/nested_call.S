.text
.globl _start
_start:
    mov $5,%edi
    call outer
    add $1,%edi
    mov $60,%eax
    syscall
outer:
    add $7,%edi
    call inner
    add $9,%edi
    ret
inner:
    add $20,%edi
    ret
