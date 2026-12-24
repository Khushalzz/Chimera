.text
.global _start
_start:
movz x0,#0xffff
movk x0,#0xffff,lsl #16
add w0,w0,#43
movz x1,#0xff
and x0,x0,x1
movz x1,#0
orr x0,x0,x1
eor x0,x0,x1
movz x8,#93
svc #0
