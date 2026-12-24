.text
.globl owned_sse2
.type owned_sse2,@function
owned_sse2:
    movdqu (%rdi), %xmm0
    movdqu (%rsi), %xmm1
    movdqa %xmm0, %xmm2
    paddb %xmm1, %xmm0
    psubw %xmm1, %xmm0
    paddd %xmm1, %xmm0
    psubq %xmm1, %xmm0
    paddw %xmm1, %xmm0
    psubd %xmm1, %xmm0
    paddq %xmm1, %xmm0
    psubb %xmm1, %xmm0
    pand %xmm2, %xmm0
    paddq %xmm1, %xmm0
    por %xmm1, %xmm0
    psubb %xmm2, %xmm0
    pxor %xmm2, %xmm0
    movdqu %xmm0, (%rdx)
    ret
.size owned_sse2, .-owned_sse2
.section .note.GNU-stack,"",@progbits
