.text
.globl owned_sse2
.type owned_sse2,@function
owned_sse2:
    movdqu (%rdi), %xmm0
    movdqu (%rsi), %xmm1
    paddb %xmm1, %xmm0
    pxor %xmm1, %xmm0
    movdqu %xmm0, (%rdx)
    ret
.size owned_sse2, .-owned_sse2
.section .note.GNU-stack,"",@progbits
