#!/usr/bin/env python3
"""Build the self-authored 16-bit bare-metal serial + isa-debug-exit probe.

No assembler, external image or download is required: the short real-mode instruction
sequence corresponding to ``lab/w5/guest_serial.asm`` is emitted directly as bytes.
Binaries are written only to the caller's output directory and are never committed.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

MARKER = b"CHIMERA_W5_SERIAL_OK\r\n"
EXPECTED_EXIT_STATUS = 1  # isa-debug-exit value 0 -> QEMU exit code (0 << 1) | 1


def build_flat_binary() -> bytes:
    msg = MARKER
    # FC            cld
    # 8C C8         mov ax, cs
    # 8E D8         mov ds, ax   (QEMU -kernel loads at CS=0x1000, DS=0; DS must equal CS)
    # BE <u16>      mov si, msg_offset
    # BA F8 03      mov dx, 0x03f8 (COM1)
    # B9 <u16>      mov cx, msg_len
    # AC            lodsb
    # EE            out dx, al
    # E2 FC         loop -4 (back to lodsb)
    # BA F4 00      mov dx, 0x00f4 (isa-debug-exit)
    # B0 00         mov al, 0
    # EE            out dx, al
    # F4            hlt
    # EB FD         jmp -3 (back to hlt)
    code = bytearray([
        0xFC, 0x8C, 0xC8, 0x8E, 0xD8,
        0xBE, 0x00, 0x00,  # patched with msg offset
        0xBA, 0xF8, 0x03,
        0xB9, 0x00, 0x00,  # patched with msg length
        0xAC, 0xEE, 0xE2, 0xFC,
        0xBA, 0xF4, 0x00,
        0xB0, 0x00, 0xEE,
        0xF4, 0xEB, 0xFD,
    ])
    assert len(code) == 27
    code[6:8] = len(code).to_bytes(2, "little")
    code[12:14] = len(msg).to_bytes(2, "little")
    return bytes(code) + msg


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path, help="Output flat binary path")
    args = parser.parse_args(argv)
    blob = build_flat_binary()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(f"built {args.out} ({len(blob)} bytes, sha256={hashlib.sha256(blob).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
