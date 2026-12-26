.text
.globl _start
_start:
    mov $-1,%rax
    and $0x100,%eax
    or $2,%eax
    cmp $0x102,%rax
    jne bad
    test $4,%eax
    jne bad
    test $2,%eax
    je bad
    cmp $0x102,%rax
    jne bad
    mov $60,%eax
    test %eax,%eax
    je bad
    mov $42,%edi
    syscall
bad:
    mov $99,%edi
    mov $60,%eax
    syscall
