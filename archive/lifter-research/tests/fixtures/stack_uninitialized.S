.text
.globl _start
_start:
    sub $8,%rsp
    mov (%rsp),%rdi
    mov $60,%eax
    syscall
