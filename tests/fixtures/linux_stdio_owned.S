/* Owned, bounded stdio-only syscall fixture. No filesystem access. */
.global _start
.text
_start:
    lea pollfd(%rip),%rdi
    mov $3,%esi
    xor %edx,%edx
    mov $7,%eax
    syscall
    test %rax,%rax
    js fail
    lea vectors(%rip),%rsi
    mov $1,%edi
    mov $2,%edx
    mov $20,%eax
    syscall
    cmp $13,%rax
    jne fail
    mov $42,%edi
    mov $231,%eax
    syscall
fail:
    mov $99,%edi
    mov $231,%eax
    syscall
.section .data
.balign 8
pollfd:
    .long 0
    .short 0,0
    .long 1
    .short 0,0
    .long 2
    .short 0,0
vectors:
    .quad first,6
    .quad second,7
.section .rodata
first:
    .ascii "HELLO "
second:
    .ascii "STDIO!\n"
.section .note.GNU-stack,"",@progbits
