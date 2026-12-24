.text
.globl _start
_start:
  mov $10000,%ecx
  mov $1,%edi
1:
  add %edi,%edi
  xor $3,%edi
  add $7,%edi
  sub $1,%ecx
  jne 1b
  mov $60,%eax
  syscall
