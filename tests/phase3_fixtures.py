"""Synthetic, self-authored binary fixtures for Phase 3 Rust tests.

Nothing here executes a guest. Every fixture is a tiny, bounded, structurally
valid (or deliberately malformed) byte image built with the standard library
only, so the same inputs can be fed to the Python and Rust inspectors.
"""
from __future__ import annotations

import io
import struct
import zipfile


def elf64_x86_64_dynamic() -> bytes:
    base = 0x400000
    raw = bytearray(0x400)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1, base + 0x180,
                     64, 0, 0, 64, 56, 3, 64, 0, 0)
    loader = b"/lib64/ld-linux-x86-64.so.2\0"
    strings = b"\0libc.so.6\0libvulkan.so.1\0"

    def ph(index, kind, offset, size):
        struct.pack_into("<IIQQQQQQ", raw, 64 + index * 56, kind, 5, offset,
                         base + offset, 0, size, size, 0x1000)

    ph(0, 1, 0, len(raw))
    ph(1, 3, 0x200, len(loader))
    ph(2, 2, 0x240, 5 * 16)
    raw[0x200:0x200 + len(loader)] = loader
    raw[0x300:0x300 + len(strings)] = strings
    for index, (tag, value) in enumerate(((1, 1), (1, 11), (5, base + 0x300),
                                          (10, len(strings)), (0, 0))):
        struct.pack_into("<qQ", raw, 0x240 + index * 16, tag, value)
    return bytes(raw)


def _elf_static(machine: int, bits: int, big_endian: bool) -> bytes:
    prefix = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2,
                                2 if big_endian else 1, 1]) + bytes(9)
    if bits == 32:
        header = struct.pack(prefix + "16sHHIIIIIHHHHHH", ident, 2, machine, 1,
                             0, 0, 0, 0, 52, 32, 0, 40, 0, 0)
        return header.ljust(64, b"\0")
    header = struct.pack(prefix + "16sHHIQQQIHHHHHH", ident, 2, machine, 1,
                         0, 0, 0, 0, 64, 56, 0, 64, 0, 0)
    return header.ljust(80, b"\0")


def elf32_mips_big_endian() -> bytes:
    return _elf_static(8, 32, True)


def elf64_aarch64_little_endian() -> bytes:
    return _elf_static(183, 64, False)


def pe64_x64_console(import_dll: bytes = b"d3d11.dll") -> bytes:
    raw = bytearray(0x400)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 60, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 0x98
    struct.pack_into("<H", raw, opt, 0x20B)
    struct.pack_into("<I", raw, opt + 16, 0x1000)
    struct.pack_into("<Q", raw, opt + 24, 0x140000000)
    struct.pack_into("<II", raw, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", raw, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", raw, opt + 68, 3)
    struct.pack_into("<I", raw, opt + 108, 16)
    struct.pack_into("<II", raw, opt + 112 + 8, 0x1000, 40)
    section = opt + 240
    raw[section:section + 8] = b".rdata\0\0"
    struct.pack_into("<IIIIIIHHI", raw, section + 8, 0x200, 0x1000, 0x200, 0x200,
                     0, 0, 0, 0, 0x40000040)
    struct.pack_into("<5I", raw, 0x200, 0x1050, 0, 0, 0x1040, 0x1060)
    raw[0x240:0x240 + len(import_dll) + 1] = import_dll + b"\0"
    struct.pack_into("<QQ", raw, 0x250, 0x1080, 0)
    struct.pack_into("<QQ", raw, 0x260, 0x1080, 0)
    raw[0x280:0x280 + 20] = b"\0\0D3D11CreateDevice\0"
    return bytes(raw)


def pe32_x86_console() -> bytes:
    raw = bytearray(0x400)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 60, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 0x84, 0x14C, 1, 0, 0, 0, 224, 0x0102)
    opt = 0x98
    struct.pack_into("<H", raw, opt, 0x10B)
    struct.pack_into("<I", raw, opt + 16, 0x1000)
    struct.pack_into("<I", raw, opt + 28, 0x400000)
    struct.pack_into("<II", raw, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", raw, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", raw, opt + 68, 3)
    struct.pack_into("<I", raw, opt + 92, 16)
    struct.pack_into("<II", raw, opt + 96 + 8, 0x1000, 40)
    section = opt + 224
    raw[section:section + 8] = b".rdata\0\0"
    struct.pack_into("<IIIIIIHHI", raw, section + 8, 0x200, 0x1000, 0x200, 0x200,
                     0, 0, 0, 0, 0x40000040)
    struct.pack_into("<5I", raw, 0x200, 0x1050, 0, 0, 0x1040, 0x1060)
    raw[0x240:0x24D] = b"kernel32.dll\0"
    struct.pack_into("<II", raw, 0x250, 0x1080, 0)
    struct.pack_into("<II", raw, 0x260, 0x1080, 0)
    raw[0x280:0x280 + 14] = b"\0\0CreateFileA\0"
    return bytes(raw)


def _mach_command(cmd: int, payload: bytes, align: int = 8) -> bytes:
    length = 8 + len(payload)
    padded = (length + align - 1) // align * align
    return struct.pack("<II", cmd, padded) + payload.ljust(padded - 8, b"\0")


def mach_thin(cpu: int = 0x0100000C, platform: int = 1,
              with_dylinker: bool = True) -> bytes:
    metal = b"/System/Library/Frameworks/Metal.framework/Versions/A/Metal\0"
    dylib_payload = struct.pack("<4I", 24, 0, 0, 0) + metal
    dylib = _mach_command(0xC, dylib_payload)
    build = _mach_command(0x32, struct.pack("<4I", platform, 0x000E0000, 0x000F0000, 0))
    commands = build + dylib
    if with_dylinker:
        loader = b"/usr/lib/dyld\0"
        commands += _mach_command(0x0E, struct.pack("<I", 12) + loader)
    # Header: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    ncmds = 2 + (1 if with_dylinker else 0)
    return struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, ncmds, len(commands), 0, 0) + commands


def mach_fat() -> bytes:
    arm = mach_thin(0x0100000C, 1, with_dylinker=False)
    amd = mach_thin(0x01000007, 7, with_dylinker=False)
    first = 64
    second = first + len(arm)
    header = struct.pack(">2I", 0xCAFEBABE, 2)
    header += struct.pack(">5I", 0x0100000C, 0, first, len(arm), 0)
    header += struct.pack(">5I", 0x01000007, 0, second, len(amd), 0)
    return header.ljust(first, b"\0") + arm + amd


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _uleb(len(payload)) + payload


def _wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _uleb(len(raw)) + raw


def wasm_wasi_preview1() -> bytes:
    type_section = _uleb(1) + b"\x60\x00\x00"
    import_section = (
        _uleb(1)
        + _wasm_name("wasi_snapshot_preview1")
        + _wasm_name("proc_exit")
        + b"\x00" + _uleb(0)
    )
    function_section = _uleb(1) + _uleb(0)
    memory_section = _uleb(1) + b"\x00" + _uleb(1)
    export_section = (
        _uleb(2)
        + _wasm_name("memory") + b"\x02" + _uleb(0)
        + _wasm_name("_start") + b"\x00" + _uleb(1)
    )
    code_section = _uleb(1) + _uleb(2) + b"\x00\x0b"
    return (b"\0asm\x01\x00\x00\x00"
            + _wasm_section(1, type_section)
            + _wasm_section(2, import_section)
            + _wasm_section(3, function_section)
            + _wasm_section(5, memory_section)
            + _wasm_section(7, export_section)
            + _wasm_section(10, code_section))


def wasm_no_wasi() -> bytes:
    return b"\0asm\x01\x00\x00\x00" + _wasm_section(1, _uleb(0))


def wasm_component() -> bytes:
    # Component-model header; no sections. Structural detail only.
    return b"\0asm\x0d\x00\x01\x00"


def dos_mz_executable() -> bytes:
    raw = bytearray(0x100)
    raw[:2] = b"MZ"
    # e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc, e_ss
    struct.pack_into("<7H", raw, 2, len(raw), 1, 0, 4, 0, 0xFFFF, 0)
    struct.pack_into("<HH", raw, 16, 0xB8, 0)  # e_sp, e_csum
    struct.pack_into("<HHH", raw, 20, 0x12, 0x03, 0x1C)  # e_ip, e_cs, e_lfarlc
    struct.pack_into("<I", raw, 60, 0x40)      # e_lfanew, no PE signature there
    return bytes(raw)


def apk_container(*, manifest_name: bytes = b"opaque synthetic manifest") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest_name)
        archive.writestr("classes.dex", b"opaque dex")
        archive.writestr("classes2.dex", b"opaque dex 2")
        archive.writestr("lib/arm64-v8a/libexample.so", b"opaque")
        archive.writestr("lib/x86_64/libexample.so", b"opaque")
        archive.writestr("lib/new-abi/libother.so", b"opaque")
    return buffer.getvalue()


def malformed_elf_ident() -> bytes:
    return b"\x7fELF" + b"\x00" * 60


def truncated_elf() -> bytes:
    return elf64_x86_64_dynamic()[:40]


def malformed_pe() -> bytes:
    return b"MZ" + b"\0" * 62 + struct.pack("<I", 0x80) + b"PE\0\0" + b"\0" * 10


def malformed_mach() -> bytes:
    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 5, 8, 0, 0) + b"\0" * 8


def malformed_wasm_truncated_section() -> bytes:
    return b"\0asm\x01\x00\x00\x00" + b"\x01\x20\x00"


def unrecognized_bytes() -> bytes:
    return b"not an executable at all\0" * 4
