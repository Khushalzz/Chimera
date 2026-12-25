.text
.globl _start
_start:
    mov $1,%eax
    call preserve
    mov $60,%eax
    call preserve
    mov $42,%edi
    syscall
preserve:
    ret
