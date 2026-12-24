/* Owned SSE2 fixture: create a repeated byte with real legacy XMM ops. */
.global _start
.section .text
_start:
    mov $0xa7, %eax
    cmp %eax, %eax
    movd %eax, %xmm8
    punpcklbw %xmm8, %xmm8
    pshuflw $0, %xmm8, %xmm8
    pshufd $0, %xmm8, %xmm8
    lea buffer(%rip), %rsi
    movdqu %xmm8, 1(%rsi)
    movdqu 1(%rsi), %xmm9
    movdqu %xmm9, 17(%rsi)
    jne fail
    mov $1, %eax
    mov $1, %edi
    mov $34, %edx
    syscall
    cmp $34, %eax
    jne fail
    xor %edi, %edi
    mov $60, %eax
    syscall
fail:
    mov $1, %edi
    mov $60, %eax
    syscall
.section .bss
buffer:
    .zero 34
.section .note.GNU-stack,"",@progbits
