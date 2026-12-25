.text
.globl _start
_start:
    mov $-1,%eax
    cmp $1,%eax
    jge fail
    jnl fail
    jb fail
    jae above
    jmp fail
above:
    mov $0,%ebx
    setl %bl
    setae %bh
    movzwl %bx,%ecx
    cmp $257,%ecx
    jne fail
    mov $-1,%rax
    mov $42,%ebx
    cmove %ebx,%eax
    cmp $42,%rax
    jne fail
    mov $-1,%rax
    cmp $1,%ecx
    cmove %ebx,%eax
    mov $0xffffffff,%edx
    cmp %rdx,%rax
    jne fail
    mov $42,%edi
    jmp done
fail: mov $99,%edi
done: mov $60,%eax; syscall
