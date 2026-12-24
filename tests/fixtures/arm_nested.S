.text
.global _start
_start:
movz x0,#40
bl outer
movz x8,#93
svc #0
outer:
sub sp,sp,#16
str x30,[sp,#8]
bl inner
ldr x30,[sp,#8]
add sp,sp,#16
ret
inner:
add x0,x0,#2
ret
