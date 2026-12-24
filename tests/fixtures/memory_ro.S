.section .rodata
msg: .ascii "read only"
.text
.globl _start
_start:
    lea msg(%rip),%rsi
    movb $88,(%rsi)
    mov $60,%eax
    xor %edi,%edi
    syscall
