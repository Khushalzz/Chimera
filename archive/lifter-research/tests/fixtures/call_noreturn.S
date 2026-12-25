.text
.globl _start
_start:
    call never_returns
    ud2
never_returns:
    mov $17,%edi
    mov $60,%eax
    syscall
