.text
.globl _start
_start:
    cpuid
    mov $60,%eax
    xor %edi,%edi
    syscall
