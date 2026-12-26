.text
.global _start
_start:
movz x0,#0
movz x1,#5
loop:
add x0,x0,x1
subs x1,x1,#1
b.ne loop
cmp x0,#15
b.eq done
movz x0,#99
b finish
done:
adds x0,x0,#0
finish:
movz x8,#93
svc #0
