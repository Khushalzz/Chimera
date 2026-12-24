.text
.globl chimera_eval
.type chimera_eval,%function
chimera_eval:
    add x0,x0,x1
    movz x2,#0x55
    eor x0,x0,x2
    ret
.size chimera_eval,.-chimera_eval
.section .note.GNU-stack,"",%progbits
