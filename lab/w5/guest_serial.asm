; Self-authored 16-bit real-mode bare-metal probe for QEMU-system x86.
; QEMU `-kernel` loads this flat binary at 0x10000 and jumps to it in real mode.
; It writes "CHIMERA_W5_SERIAL_OK\r\n" to COM1 (0x3f8) and triggers
; `-device isa-debug-exit,iobase=0xf4,iosize=0x04` with value 0, which makes
; QEMU exit with status (0 << 1) | 1 == 1. No guest OS or disk image is needed.
;
; lab/w5/build_fixture.py emits the equivalent machine code directly in Python,
; so an assembler is not required to build this fixture.

BITS 16
ORG 0x0000

start:
    cld
    mov ax, cs
    mov ds, ax          ; QEMU -kernel loads at CS=0x1000, DS=0
    mov si, msg
    mov dx, 0x03f8
    mov cx, msg_len
.next:
    lodsb
    out dx, al
    loop .next
    mov dx, 0x00f4
    xor al, al
    out dx, al
.halt:
    hlt
    jmp .halt

msg db "CHIMERA_W5_SERIAL_OK", 13, 10
msg_len equ $ - msg
