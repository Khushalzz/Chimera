.text
.globl _start
_start:
    mov $6,%ecx
    xor %edi,%edi
1:
    add $7,%edi
    sub $1,%ecx
    cmp $0,%ecx
    jne 1b
    mov $60,%eax
    syscall
