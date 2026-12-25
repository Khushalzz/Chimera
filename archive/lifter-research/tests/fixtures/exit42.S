.text
.globl _start
_start:
    mov $60,%eax
    mov $42,%edi
    syscall
