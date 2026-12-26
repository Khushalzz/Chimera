.text
.globl _start
_start:
    call recursive
    mov $60,%eax
    mov $42,%edi
    syscall
recursive:
    call recursive
    ret
