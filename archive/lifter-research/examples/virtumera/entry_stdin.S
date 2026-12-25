/* Original VirtuMera: one bounded line from Linux stdin, then render.
 * One-byte reads handle short reads and stop without consuming a second line.
 * This guest never opens a file or accesses another descriptor.
 */
.global _start
.global game_write
.extern workload_argv
.extern workload_usage
.section .text
_start:
    xor %ebx,%ebx
    xor %ebp,%ebp
    xor %r12d,%r12d
    lea .Linput(%rip),%r13
    xor %r14d,%r14d
    xor %r15d,%r15d
.Lread:
    /* Invariant: 0 <= r12 <= 8. Read only at buffer[r12]. */
    xor %eax,%eax
    xor %edi,%edi
    lea (%r13,%r12),%rsi
    mov $1,%edx
    syscall
    cmp $0,%rax
    je .Lfinish
    cmp $1,%rax
    jne .Lusage
    movzbl (%r13,%r12),%eax
    cmp $10,%eax
    je .Lfinish
    /* Embedded NUL is invalid, not an early C-string terminator. */
    test %eax,%eax
    je .Lusage
    cmp $8,%r12
    je .Lusage
    add $1,%r12
    jmp .Lread
.Lfinish:
    movb $0,(%r13,%r12)
    mov %r13,%rdi
    call workload_argv
    jmp .Lexit
.Lusage:
    call workload_usage
.Lexit:
    mov %eax,%edi
    mov $60,%eax
    syscall

game_write:
    mov %rsi,%rdx
    mov %rdi,%rsi
    mov $1,%edi
    mov $1,%eax
    syscall
    ret

.section .bss
.balign 16
.Linput:
    .zero 10
.section .note.GNU-stack,"",@progbits
