/* Original, tiny Linux x86-64 entry and stdout adapter. */
.global _start
.global game_write
.extern workload
.section .text
_start:
    xor %ebx,%ebx
    xor %ebp,%ebp
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    xor %r15d,%r15d
    call workload
    mov %eax,%edi
    mov $60,%eax
    syscall

/* void game_write(const unsigned char *buf, unsigned long len)
 * ABI: rdi = buf, rsi = len. Guest uses only Linux write(1)/exit(60).
 */
game_write:
    mov %rsi,%rdx
    mov %rdi,%rsi
    mov $1,%edi
    mov $1,%eax
    syscall
    ret
.section .note.GNU-stack,"",@progbits
