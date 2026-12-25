.data
.balign 8
slot: .space 8192
.text
.global _start
_start:
 movz x1,#0x50,lsl #16
 mov x2,x1
 movz w0,#0x1234
 strh w0,[x1,#0]
 movz w0,#0xbeef
 strh w0,[x1,#2]
 strh w0,[x1,#8190]
 movn x3,#0
 ldrh w3,[x1,#8190]
 cmp x3,x0
 b.ne fail
 cmp x1,x2
 b.ne fail
 movz x0,#1
 movz x2,#4
 movz x8,#64
 svc #0
 movz x0,#42
 movz x8,#93
 svc #0
fail:
 movz x0,#99
 movz x8,#93
 svc #0
