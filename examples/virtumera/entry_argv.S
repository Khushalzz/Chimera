/* Owned Linux x86-64 process-entry variant. A single optional argv string
 * supplies up to eight R/L/U/D moves. Original entry.S remains unchanged.
 */
.global _start
.global game_write
.extern workload
.extern workload_argv
.extern workload_usage
.section .text
_start:
    xor %ebx,%ebx
    xor %ebp,%ebp
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    xor %r15d,%r15d
    mov (%rsp),%rax
    cmp $1,%rax
    je .Ldefault
    cmp $2,%rax
    jne .Lusage
    mov 16(%rsp),%rdi
    call workload_argv
    jmp .Lexit
.Ldefault:
    call workload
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
.section .note.GNU-stack,"",@progbits
