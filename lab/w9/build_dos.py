#!/usr/bin/env python3
"""Hand-assemble a DOS .COM fixture that writes CHIMERA_W9_DOS_OK to RESULT.TXT and exits.

DOS INT 21h AH=09h writes to guest VGA text memory, not host stdout, so the guest writes
its marker to a file in its current directory (guest C:, mounted from the artifact's
parent directory) using INT 21h AH=3Ch/40h/3Eh, then exits cleanly with AH=4Ch, AL=0.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

RESULT_FILENAME = "RESULT.TXT"
RESULT_NAME_BYTES = RESULT_FILENAME.encode("ascii") + b"\x00"
RESULT_BYTES = b"CHIMERA_W9_DOS_OK\r\n"


def build_com() -> bytes:
    # A .COM file is loaded at segment offset 0x100 with DS=CS=segment; offsets below
    # are file offsets for layout and ORG + file_offset for DS:DX pointers (PSP is 256 B).
    org = 0x100
    code = bytearray([
        0xB4, 0x3C,                  # 0: mov ah, 0x3c (create/truncate file)
        0x31, 0xC9,                  # 2: xor cx, cx (normal file attribute)
        0xBA, 0x00, 0x00,            # 4: mov dx, name_ptr (imm16 at [5:7])
        0xCD, 0x21,                  # 7: int 0x21
        0x72, 0x00,                  # 9: jc fail (rel8 at [10])
        0x89, 0xC3,                  # 11: mov bx, ax (file handle)
        0xB4, 0x40,                  # 13: mov ah, 0x40 (write to file)
        0xB9, 0x00, 0x00,            # 15: mov cx, len(RESULT_BYTES) (imm16 at [16:18])
        0xBA, 0x00, 0x00,            # 18: mov dx, data_ptr (imm16 at [19:21])
        0xCD, 0x21,                  # 21: int 0x21
        0x72, 0x00,                  # 23: jc fail (rel8 at [24])
        0xB4, 0x3E,                  # 25: mov ah, 0x3e (close file / flush)
        0xCD, 0x21,                  # 27: int 0x21
        0xB8, 0x00, 0x4C,            # 29: mov ax, 0x4c00 (exit with return code 0)
        0xCD, 0x21,                  # 32: int 0x21
        0xB8, 0x01, 0x4C,            # 34 fail: mov ax, 0x4c01 (exit with return code 1)
        0xCD, 0x21,                  # 37: int 0x21
    ])
    fail_offset = 34
    name_file_offset = len(code)  # 39
    assert name_file_offset == 39
    data_file_offset = name_file_offset + len(RESULT_NAME_BYTES)  # 50
    code[10] = fail_offset - 11  # next instruction after first jc is at file offset 11
    code[24] = fail_offset - 25  # next instruction after second jc is at file offset 25
    code[5:7] = struct.pack("<H", org + name_file_offset)
    code[16:18] = struct.pack("<H", len(RESULT_BYTES))
    code[19:21] = struct.pack("<H", org + data_file_offset)
    return bytes(code) + RESULT_NAME_BYTES + RESULT_BYTES


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    blob = build_com()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(f"built {args.out} ({len(blob)} bytes, sha256={hashlib.sha256(blob).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
