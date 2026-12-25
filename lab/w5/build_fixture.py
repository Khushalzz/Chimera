#!/usr/bin/env python3
"""Build the self-authored 32-bit Multiboot v1 serial + isa-debug-exit probe.

QEMU x86 ``-kernel`` only boots Linux bzImage, Multiboot or PVH images; a raw 16-bit flat
file is misparsed and fails before guest code runs. This emits a Multiboot v1 image with
explicit load addresses (flags bit 16) matching ``lab/w5/guest_serial.asm`` in pure
Python—no assembler, external image or download. Never commit the generated ``.bin``.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

MARKER = b"CHIMERA_W5_SERIAL_OK\r\n"
EXPECTED_EXIT_STATUS = 1  # isa-debug-exit value 0 -> QEMU exit code (0 << 1) | 1
LOAD_ADDR = 0x00100000
HEADER_SIZE = 32


def build_flat_binary() -> bytes:
    msg = MARKER
    # 32-bit protected-mode entry (QEMU multiboot option ROM enters CS=0x8, DS=0x10, paging off).
    code = bytearray([
        0xBC, 0x00, 0x00, 0x20, 0x00,  # mov esp, 0x200000 (own stack at 2 MiB)
        0xBA, 0xF8, 0x03, 0x00, 0x00,  # mov edx, 0x03f8 (COM1)
        0xBE, 0x00, 0x00, 0x00, 0x00,  # mov esi, msg_addr (imm32 at [11:15])
        0xB9, 0x00, 0x00, 0x00, 0x00,  # mov ecx, msg_len (imm32 at [16:20])
        0xAC, 0xEE, 0xE2, 0xFC,        # lodsb; out dx, al; loop -4 (back to lodsb at 20)
        0xBA, 0xF4, 0x00, 0x00, 0x00,  # mov edx, 0x00f4 (isa-debug-exit)
        0xB0, 0x00, 0xEE,              # mov al, 0; out dx, al
        0xF4, 0xEB, 0xFD,              # hlt; jmp -3 (back to hlt at 32)
    ])
    assert len(code) == 35
    msg_addr = LOAD_ADDR + HEADER_SIZE + len(code)
    code[11:15] = struct.pack("<I", msg_addr)
    code[16:20] = struct.pack("<I", len(msg))
    body = bytes(code) + msg
    flags = 0x00010000  # MULTIBOOT_HEADER_HAS_ADDR: required for flat images in QEMU
    header = struct.pack(
        "<8I",
        0x1BADB002, flags, (-(0x1BADB002 + flags)) & 0xFFFFFFFF,
        LOAD_ADDR, LOAD_ADDR, LOAD_ADDR + HEADER_SIZE + len(body), 0,
        LOAD_ADDR + HEADER_SIZE,
    )
    assert len(header) == HEADER_SIZE
    return header + body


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
