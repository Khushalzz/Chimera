/* Original bounded byte-sort utility. Own Linux ELF, no libc or assets.
 * Reads one printable ASCII argv string, sorts bytes, and prints both the
 * sorted string and sorted unique bytes. The input is not embedded in code.
 */
.global _start
.section .text
_start:
    mov (%rsp),%rax
    cmp $2,%rax
    jne .Lbad
    mov 16(%rsp),%r13
    lea .Lbuf(%rip),%r14
    xor %r12d,%r12d
.Lcopy:
    movzbl (%r13,%r12),%eax
    test %eax,%eax
    je .Lsort
    cmp $64,%r12
    jae .Lbad
    cmp $32,%eax
    jb .Lbad
    cmp $126,%eax
    ja .Lbad
    mov %al,(%r14,%r12)
    add $1,%r12
    jmp .Lcopy
.Lsort:
    /* Adjacent exchanges; the active suffix decreases at each pass. */
    mov %r12,%r10
.Louter:
    cmp $1,%r10
    jbe .Lprint
    sub $1,%r10
    xor %r8d,%r8d
.Linner:
    cmp %r10,%r8
    jae .Louter
    movzbl (%r14,%r8),%eax
    movzbl 1(%r14,%r8),%ecx
    cmp %ecx,%eax
    jbe .Lnext
    mov %cl,(%r14,%r8)
    mov %al,1(%r14,%r8)
.Lnext:
    add $1,%r8
    jmp .Linner
.Lprint:
    movb $10,(%r14,%r12)
    mov $1,%eax
    mov $1,%edi
    mov %r14,%rsi
    lea 1(%r12),%rdx
    syscall
    /* Compact sorted bytes in-place. Invariant: write index <= read index. */
    xor %r8d,%r8d
    xor %r9d,%r9d
    xor %r15d,%r15d
.Lunique:
    cmp %r12,%r8
    jae .Ldone
    movzbl (%r14,%r8),%eax
    cmp %r15d,%eax
    je .Lskip
    mov %eax,%r15d
    mov %al,(%r14,%r9)
    add $1,%r9
.Lskip:
    add $1,%r8
    jmp .Lunique
.Ldone:
    movb $10,(%r14,%r9)
    mov $1,%eax
    mov $1,%edi
    mov %r14,%rsi
    lea 1(%r9),%rdx
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
.Lbad:
    mov $2,%edi
    mov $60,%eax
    syscall
.section .bss
.balign 16
.Lbuf:
    .zero 65
.section .note.GNU-stack,"",@progbits
