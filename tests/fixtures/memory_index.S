.section .bss
.balign 16
table: .skip 16
.text
.globl _start
_start:
    lea table(%rip),%rsi
    mov $2,%ecx
    mov $42,%eax
    mov %eax,(%rsi,%rcx,4)
    mov (%rsi,%rcx,4),%edi
    mov $60,%eax
    syscall
