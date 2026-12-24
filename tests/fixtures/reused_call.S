.text
.globl _start
_start:
    mov $1,%edi
    call twice
    add $3,%edi
    call twice
    add $32,%edi
    mov $60,%eax
    syscall
twice:
    add %edi,%edi
    ret
