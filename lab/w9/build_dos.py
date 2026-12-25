#!/usr/bin/env python3
"""Hand-assemble a tiny DOS .COM fixture that prints CHIMERA_W9_DOS_OK and exits."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

MSG = b"CHIMERA_W9_DOS_OK\r\n$"


def build_com() -> bytes:
    # B4 09       mov ah, 09h   (DOS write string)
    # BA 0B 00    mov dx, 000Bh (offset of msg)
    # CD 21       int 21h
    # B4 4C       mov ah, 4Ch   (DOS exit)
    # CD 21       int 21h
    code = bytes([0xB4, 0x09, 0xBA, 0x0B, 0x00, 0xCD, 0x21,
                  0xB4, 0x4C, 0xCD, 0x21])
    assert len(code) == 11
    return code + MSG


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
