.data
.balign 8
slot: .quad 0
.quad 0
.text
.global _start
_start:
movz x1,#0x50,lsl #16
movz x2,#42
str x2,[x1,#8]
ldr w0,[x1,#8]
movz x8,#93
svc #0
