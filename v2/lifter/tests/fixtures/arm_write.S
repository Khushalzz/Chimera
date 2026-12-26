.data
msg: .ascii "ARM\n"
.text
.global _start
_start:
movz x0,#1
movz x1,#0x50,lsl #16
movz x2,#4
movz x8,#64
svc #0
movz x0,#42
movz x8,#93
svc #0
