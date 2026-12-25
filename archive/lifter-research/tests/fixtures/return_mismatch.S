.text
.globl _start
_start:
    call inner
    mov $42,%edi
    mov $60,%eax
    syscall
inner:
    movq $0,(%rsp)
    ret
