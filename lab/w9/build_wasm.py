#!/usr/bin/env python3
"""Hand-encode minimal WASI preview1 and malformed WebAssembly fixtures (no binaries committed)."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


def leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + leb(len(payload)) + payload


MARKER = b"CHIMERA_W9_WASM_OK\n"


def wasi_preview1_module() -> bytes:
    """Minimal core module importing wasi_snapshot_preview1.fd_write and exporting _start.

    _start writes MARKER to stdout (fd 1) via a single iovec at memory offset 32
    pointing to the string at offset 0, then returns.
    """
    module = b"wasi_snapshot_preview1"
    field = b"fd_write"
    type_section = section(1, leb(1) + b"\x60" + leb(4) + b"\x7f\x7f\x7f\x7f" + leb(1) + b"\x7f")
    import_entry = (leb(len(module)) + module + leb(len(field)) + field
                    + b"\x00" + leb(0))
    import_section = section(2, leb(1) + import_entry)
    func_section = section(3, leb(1) + leb(0))
    memory_section = section(5, leb(1) + b"\x00" + leb(1))
    export_name = b"_start"
    export_section = section(7, leb(1) + leb(len(export_name)) + export_name + b"\x00" + leb(1))
    # i32.const 1 (fd), 32 (iovs), 1 (iovs_len), 64 (nwritten); call 0; drop; end
    code_body = b"\x00" + b"\x41\x01\x41\x20\x41\x01\x41\x40\x10\x00\x1a\x0b"
    code_section = section(10, leb(1) + leb(len(code_body)) + code_body)
    iovec = len(MARKER).to_bytes(4, "little")
    iovec = (0).to_bytes(4, "little") + iovec
    seg0 = b"\x00" + b"\x41\x00\x0b" + leb(len(MARKER)) + MARKER
    seg1 = b"\x00" + b"\x41\x20\x0b" + leb(len(iovec)) + iovec
    data_section = section(11, leb(2) + seg0 + seg1)
    return b"\x00asm\x01\x00\x00\x00" + b"".join(
        (type_section, import_section, func_section, memory_section,
         export_section, code_section, data_section))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    blob = wasi_preview1_module()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(f"built {args.out} ({len(blob)} bytes, sha256={hashlib.sha256(blob).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
