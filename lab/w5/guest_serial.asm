; Self-authored 32-bit Multiboot v1 bare-metal probe for QEMU-system x86 `-kernel`.
; QEMU x86 -kernel requires Linux HdrS, Multiboot or PVH images (not raw 16-bit flat files).
; Multiboot option ROM enters 32-bit protected mode (CS=0x8, DS=0x10, paging off, EAX=0x2BADB002)
; and jumps to `entry` with our own stack set to 0x200000. It writes
; "CHIMERA_W5_SERIAL_OK\r\n" to COM1 (0x3f8) and triggers isa-debug-exit on port 0xf4 with
; value 0, which makes QEMU exit with status (0 << 1) | 1 == 1. No OS/disk image needed.
;
; lab/w5/build_fixture.py emits the exact equivalent bytes in Python without an assembler.

BITS 32
ORG 0x100000

LOAD_ADDR equ 0x100000
MB_MAGIC  equ 0x1BADB002
MB_FLAGS  equ 0x00010000

header_start:
    dd MB_MAGIC, MB_FLAGS, -(MB_MAGIC + MB_FLAGS)
    dd header_start, LOAD_ADDR, code_end, 0, entry

entry:
    mov esp, 0x200000
    mov edx, 0x03f8
    mov esi, msg
    mov ecx, msg_len
.next:
    lodsb
    out dx, al
    loop .next
    mov edx, 0x00f4
    mov al, 0
    out dx, al
.halt:
    hlt
    jmp .halt

msg:
    db "CHIMERA_W5_SERIAL_OK", 13, 10
msg_len equ $ - msg
code_end:
