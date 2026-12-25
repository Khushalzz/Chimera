.text
.globl _start
_start:
    mov $1,%edi
    call recur
    mov $60,%eax
    syscall
recur:
    cmp $0,%edi
    je done
    call recur
done:
    ret
