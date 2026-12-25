.text
.globl _start
_start:
    test %eax,%eax
    mov $60,%eax
    mov $42,%edi
    syscall
