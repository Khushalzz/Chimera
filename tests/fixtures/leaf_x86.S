.text
.globl chimera_eval
.type chimera_eval,@function
chimera_eval:
    mov %rdi,%rax
    add %rsi,%rax
    xor $0x55,%rax
    ret
.size chimera_eval,.-chimera_eval
.section .note.GNU-stack,"",@progbits
