.section .bss
value: .skip 8
.section .data
msg: .ascii "AOT\n"
.text
.globl _start
_start:
    lea value(%rip),%rsi
    movq (%rsi),%rax
    cmp $0,%rax
    jne fail
    movq $42,(%rsi)
    movq (%rsi),%rdi
    cmp $42,%rdi
    jne fail
    lea msg(%rip),%rsi
    movb $88,(%rsi)
    mov $1,%eax
    mov $1,%edi
    mov $4,%edx
    syscall
    mov $60,%eax
    mov $42,%edi
    syscall
fail:
    mov $60,%eax
    mov $99,%edi
    syscall
