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
    name_offset = 30  # length of code below
    data_offset = name_offset + len(RESULT_NAME_BYTES)
    code = bytearray([
        0xB4, 0x3C,                  # mov ah, 0x3c (create/truncate file)
        0x31, 0xC9,                  # xor cx, cx (normal file attribute)
        0xBA, 0x00, 0x00,            # mov dx, name_offset (imm16 at [5:7])
        0xCD, 0x21,                  # int 0x21
        0x89, 0xC3,                  # mov bx, ax (file handle)
        0xB4, 0x40,                  # mov ah, 0x40 (write to file)
        0xB9, 0x00, 0x00,            # mov cx, len(RESULT_BYTES) (imm16 at [14:16])
        0xBA, 0x00, 0x00,            # mov dx, data_offset (imm16 at [17:19])
        0xCD, 0x21,                  # int 0x21
        0xB4, 0x3E,                  # mov ah, 0x3e (close file / flush)
        0xCD, 0x21,                  # int 0x21
        0xB8, 0x00, 0x4C,            # mov ax, 0x4c00 (exit with return code 0)
        0xCD, 0x21,                  # int 0x21
    ])
    assert len(code) == name_offset == 30
    code[5:7] = struct.pack("<H", name_offset)
    code[14:16] = struct.pack("<H", len(RESULT_BYTES))
    code[17:19] = struct.pack("<H", data_offset)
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
