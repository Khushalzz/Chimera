.section .rodata
msg: .ascii "CHIMERA AOT\n"
.set n, .-msg
.text
.globl _start
_start:
    mov $1,%eax
    mov $1,%edi
    lea msg(%rip),%rsi
    mov $n,%edx
    syscall
    mov $60,%eax
    mov $0,%edi
    syscall
