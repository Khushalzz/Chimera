.text
.globl owned_sse2_fill16
.type owned_sse2_fill16,@function
owned_sse2_fill16:
    movd %edi, %xmm0
    punpcklbw %xmm0, %xmm0
    pshuflw $0, %xmm0, %xmm0
    pshufd $0x44, %xmm0, %xmm0
    movdqu %xmm0, (%rsi)
    ret
.size owned_sse2_fill16, .-owned_sse2_fill16
.section .note.GNU-stack,"",@progbits
