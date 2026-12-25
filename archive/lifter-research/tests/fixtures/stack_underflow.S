.text
.globl _start
_start:
    pop %rdi
    mov $60,%eax
    syscall
