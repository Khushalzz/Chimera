"""Strict, bounded PE32+ (AMD64) loader that maps sections into a guest image.

The returned ``PeImage`` exposes the exact attribute surface consumed by the
existing unmodified ``chimera.x86_lifter.lift_x86_image`` adapter:
``entry``, ``segments`` (``chimera.elf.Segment`` with PF_R/PF_W/PF_X), ``machine``,
``tls`` and ``read_exec``.  It additionally records PE metadata: preferred and
load base, parsed base relocations, and bound imports.

Admission is deliberately narrow: PE32+ little-endian AMD64 EXE only, no
writable+executable sections, no TLS/bound/delay/CLR directories, explicit
rejection of unsupported relocation types, and explicit rejection of every
unmodeled Win32 import.  Loading never executes guest bytes.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import struct

from .elf import Segment, PF_R, PF_W, PF_X
from .memory import STACK_TOP, STACK_SIZE, VIRTUAL_ARENA_LO, VIRTUAL_ARENA_SIZE
from . import pe_reloc
from . import win32_imports

STACK_LO = STACK_TOP - STACK_SIZE

MAX_FILE = 16 * 1024 * 1024
MAX_SECTIONS = 96
MAX_MAPPED = 64 * 1024 * 1024
MAX_E_LFANEW = 0x10000
MAX_IMPORT_DLLS = 32
MAX_IMPORTS = win32_imports.MAX_IMPORT_THUNKS
MAX_STATIC_STRING = 1 << 20
MASK64 = (1 << 64) - 1

IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x00004550
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B
IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_ARCHITECTURE = 7
DIR_GLOBALPTR = 8
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_BOUND_IMPORT = 11
DIR_IAT = 12
DIR_DELAY_IMPORT = 13
DIR_CLR_RUNTIME = 14
DIR_RESERVED = 15
DIR_NAMES = {
    DIR_EXPORT: 'export', DIR_IMPORT: 'import', DIR_RESOURCE: 'resource',
    DIR_EXCEPTION: 'exception', DIR_SECURITY: 'security', DIR_BASERELOC: 'basereloc',
    DIR_DEBUG: 'debug', DIR_ARCHITECTURE: 'architecture', DIR_GLOBALPTR: 'globalptr',
    DIR_TLS: 'tls', DIR_LOAD_CONFIG: 'load_config', DIR_BOUND_IMPORT: 'bound_import',
    DIR_IAT: 'iat', DIR_DELAY_IMPORT: 'delay_import', DIR_CLR_RUNTIME: 'clr_runtime',
    DIR_RESERVED: 'reserved',
}
# Directories that would require semantics this loader deliberately does not model.
UNSUPPORTED_DIRS = (DIR_TLS, DIR_BOUND_IMPORT, DIR_DELAY_IMPORT, DIR_CLR_RUNTIME, DIR_SECURITY, DIR_RESERVED)


class PeFormatError(ValueError):
    """Explicit PE32+ admission or mapping failure."""


@dataclass(frozen=True)
class PeImport:
    dll: str
    name: str | None
    ordinal: int | None
    iat_slot: int
    stub: int | None


@dataclass(frozen=True)
class PeImage:
    entry: int
    segments: tuple[Segment, ...]
    image_base: int
    load_base: int
    size_of_image: int
    imports: tuple[PeImport, ...] = ()
    relocations: int = 0
    machine: int = 62
    tls: None = None

    def read_exec(self, addr: int, max_bytes: int) -> bytes:
        """Read at most max_bytes from one mapped executable section."""
        if max_bytes < 0:
            raise ValueError('negative executable read length')
        for seg in self.segments:
            if seg.flags & PF_X and seg.vaddr <= addr < seg.vaddr + len(seg.data):
                pos = addr - seg.vaddr
                return seg.data[pos:pos + max_bytes]
        raise ValueError(f'address 0x{addr:x} is not file-backed executable PE memory')

    def read_static(self, addr: int, max_bytes: int) -> bytes:
        """Read mapped readable bytes (zero-filling BSS) for static folding."""
        if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > MAX_STATIC_STRING + 1:
            raise ValueError('invalid static read length')
        for seg in self.segments:
            if seg.flags & PF_R and seg.vaddr <= addr < seg.vaddr + seg.memsz:
                pos = addr - seg.vaddr
                end = min(seg.memsz, pos + max_bytes)
                data = seg.data[pos:min(len(seg.data), end)]
                return data + bytes(end - pos - len(data))
        raise ValueError(f'address 0x{addr:x} is not in a readable PE mapping')

    @property
    def imports_by_iat(self) -> dict[int, PeImport]:
        return {imp.iat_slot: imp for imp in self.imports}


@dataclass
class _Section:
    name: str
    rva: int
    memsz: int
    rawsz: int
    buf: bytearray
    flags: int


@dataclass(frozen=True)
class _RawImport:
    dll: str
    name: str | None
    ordinal: int | None
    iat_rva: int


class _Mapping:
    """RVA-addressed view over mutable mapped sections."""

    def __init__(self, sections: list[_Section]):
        self.sections = tuple(sorted(sections, key=lambda s: s.rva))

    def find(self, rva: int, size: int, *, readable: bool = False, file_backed: bool = False):
        if type(rva) is not int or type(size) is not int or rva < 0 or size < 0 or rva + size > MASK64 + 1:
            raise PeFormatError(f'invalid RVA range 0x{rva:x}+{size}')
        for sec in self.sections:
            limit = sec.rawsz if file_backed else sec.memsz
            if sec.rva <= rva and rva + size <= sec.rva + limit:
                if readable and not (sec.flags & PF_R):
                    raise PeFormatError(f'RVA 0x{rva:x} is not in a readable section ({sec.name})')
                return sec, rva - sec.rva
        qualifier = (' readable' if readable else '') + (' file-backed' if file_backed else '')
        raise PeFormatError(f'RVA 0x{rva:x}+{size} is not in a mapped{qualifier} section')

    def resolve_buf(self, rva: int, size: int) -> tuple[bytearray, int]:
        """Mutable load-time view used by base relocation application."""
        sec, off = self.find(rva, size)
        return sec.buf, off

    def read(self, rva: int, size: int, *, readable: bool = True, file_backed: bool = False) -> bytes:
        sec, off = self.find(rva, size, readable=readable, file_backed=file_backed)
        return bytes(sec.buf[off:off + size])

    def read_cstr(self, rva: int, *, max_len: int, file_backed: bool = True) -> str:
        if type(rva) is not int or rva < 0:
            raise PeFormatError(f'invalid string RVA 0x{rva:x}')
        for sec in self.sections:
            limit = sec.rawsz if file_backed else sec.memsz
            if sec.rva <= rva < sec.rva + limit:
                if not (sec.flags & PF_R):
                    raise PeFormatError(f'string RVA 0x{rva:x} is not in a readable section ({sec.name})')
                start = rva - sec.rva
                end = min(limit, start + max_len + 1)
                raw = bytes(sec.buf[start:end])
                nul = raw.find(b'\0')
                if nul < 0:
                    raise PeFormatError(f'unterminated string at RVA 0x{rva:x} (limit {max_len})')
                text = raw[:nul]
                if not text:
                    raise PeFormatError(f'empty string at RVA 0x{rva:x}')
                if any(b < 0x20 or b > 0x7e for b in text):
                    raise PeFormatError(f'non-printable string at RVA 0x{rva:x}')
                return text.decode('ascii')
        raise PeFormatError(f'string RVA 0x{rva:x} is not in a mapped section')


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _parse_imports(mapping: _Mapping, imp_rva: int, imp_size: int, *, size_of_image: int) -> tuple[_RawImport, ...]:
    if imp_size < 20:
        raise PeFormatError('import directory is smaller than one descriptor')
    if imp_rva + imp_size > size_of_image:
        raise PeFormatError('import directory exceeds SizeOfImage')
    out: list[_RawImport] = []
    slots: set[int] = set()
    desc_off = 0
    dll_count = 0
    terminated = False
    while desc_off + 20 <= imp_size:
        desc = mapping.read(imp_rva + desc_off, 20)
        orig, timestamp, forwarder, name_rva, first_thunk = struct.unpack('<IIIII', desc)
        if orig == 0 and timestamp == 0 and forwarder == 0 and name_rva == 0 and first_thunk == 0:
            terminated = True
            break
        dll_count += 1
        if dll_count > MAX_IMPORT_DLLS:
            raise PeFormatError('import DLL descriptor limit exceeded')
        if name_rva == 0 or first_thunk == 0:
            raise PeFormatError('import descriptor is missing a DLL name or IAT RVA')
        dll = mapping.read_cstr(name_rva, max_len=win32_imports.MAX_DLL_NAME)
        if timestamp != 0 or forwarder != 0:
            raise PeFormatError(f'bound or forwarded import descriptor unsupported for {dll}')
        int_rva = orig if orig else first_thunk
        i = 0
        while True:
            if i >= MAX_IMPORTS:
                raise PeFormatError('import thunk limit exceeded')
            if len(out) + 1 > MAX_IMPORTS:
                raise PeFormatError('total import limit exceeded')
            raw_thunk = int.from_bytes(mapping.read(int_rva + 8 * i, 8, file_backed=True), 'little')
            if raw_thunk == 0:
                break
            if raw_thunk & (1 << 63):
                if raw_thunk & 0x7fff_ffff_ffff_0000:
                    raise PeFormatError(f'malformed ordinal import thunk 0x{raw_thunk:016x} in {dll}')
                name = None
                ordinal = raw_thunk & 0xffff
            else:
                if raw_thunk < 2 or raw_thunk + 2 > size_of_image:
                    raise PeFormatError(f'import-by-name RVA 0x{raw_thunk:x} outside image in {dll}')
                mapping.read(raw_thunk, 2, file_backed=True)  # hint validated present
                name = mapping.read_cstr(raw_thunk + 2, max_len=win32_imports.MAX_FUNC_NAME)
                ordinal = None
            iat_rva = first_thunk + 8 * i
            if iat_rva in slots:
                raise PeFormatError(f'duplicate import IAT slot RVA 0x{iat_rva:x}')
            mapping.find(iat_rva, 8, file_backed=True)
            slots.add(iat_rva)
            out.append(_RawImport(dll, name, ordinal, iat_rva))
            i += 1
        if i == 0:
            raise PeFormatError(f'import descriptor for {dll} contains no thunks')
        desc_off += 20
    if not terminated:
        raise PeFormatError('unterminated import directory (missing null descriptor)')
    if not out:
        raise PeFormatError('import directory contains no imports')
    return tuple(out)


def _validate_stub(stub: int, *, load_base: int, size_of_image: int) -> None:
    if type(stub) is not int or not 0 <= stub <= MASK64:
        raise PeFormatError('import resolver returned an invalid stub address')
    lo, hi = win32_imports.stub_range()
    if not lo <= stub < hi:
        raise PeFormatError(f'import stub 0x{stub:x} is outside the modeled stub region [0x{lo:x}, 0x{hi:x})')
    if load_base < stub < load_base + size_of_image:
        raise PeFormatError(f'import stub 0x{stub:x} overlaps the mapped image')
    if stub < STACK_TOP and STACK_LO < stub + 0x10:
        raise PeFormatError(f'import stub 0x{stub:x} overlaps the synthetic stack')
    if stub < VIRTUAL_ARENA_LO + VIRTUAL_ARENA_SIZE and VIRTUAL_ARENA_LO < stub + 0x10:
        raise PeFormatError(f'import stub 0x{stub:x} overlaps the virtual Linux arena')


def _bind_imports(raw_imports: tuple[_RawImport, ...], mapping: _Mapping, *, load_base: int,
                  size_of_image: int, resolver) -> tuple[PeImport, ...]:
    imports: list[PeImport] = []
    stub_owner: dict[int, tuple] = {}
    for ri in sorted(raw_imports, key=lambda r: r.iat_rva):
        stub = resolver(ri.dll, ri.name, ri.ordinal)
        _validate_stub(stub, load_base=load_base, size_of_image=size_of_image)
        key = (ri.dll.lower(), ri.name, ri.ordinal)
        owner = stub_owner.get(stub)
        if owner is not None and owner != key:
            raise PeFormatError(f'import resolver reused stub 0x{stub:x} for different symbols')
        stub_owner[stub] = key
        sec, off = mapping.find(ri.iat_rva, 8, file_backed=True)
        sec.buf[off:off + 8] = stub.to_bytes(8, 'little')
        imports.append(PeImport(ri.dll, ri.name, ri.ordinal, load_base + ri.iat_rva, stub))
    return tuple(imports)


def load_pe_bytes(raw: bytes, *, load_base: int | None = None, bind_imports: bool = True,
                  resolver=None) -> PeImage:
    """Parse, map and (optionally) bind imports of an in-memory PE32+ image."""
    if type(raw) is not bytes:
        raise PeFormatError('PE input must be immutable bytes')
    if len(raw) > MAX_FILE:
        raise PeFormatError('PE exceeds file size limit')
    if len(raw) < 0x40:
        raise PeFormatError('truncated DOS header')
    if raw[:2] != b'MZ':
        raise PeFormatError('missing MZ DOS signature')
    e_lfanew = struct.unpack_from('<I', raw, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew > MAX_E_LFANEW or e_lfanew + 24 > len(raw):
        raise PeFormatError(f'invalid e_lfanew 0x{e_lfanew:x}')
    if raw[e_lfanew:e_lfanew + 4] != b'PE\0\0':
        raise PeFormatError('missing PE signature')
    coff = e_lfanew + 4
    machine, nsec, _timestamp, _symptr, _nsyms, opt_size, chars = struct.unpack_from('<HHIIIHH', raw, coff)
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise PeFormatError(f'unsupported PE machine 0x{machine:x}; requires AMD64 (0x8664)')
    if nsec < 1 or nsec > MAX_SECTIONS:
        raise PeFormatError(f'invalid PE section count {nsec}')
    if not (chars & IMAGE_FILE_EXECUTABLE_IMAGE):
        raise PeFormatError('PE is not marked IMAGE_FILE_EXECUTABLE_IMAGE')
    if chars & IMAGE_FILE_DLL:
        raise PeFormatError('DLL images are unsupported; requires a console EXE')
    opt = coff + 20
    if opt_size < 112 or opt + opt_size > len(raw):
        raise PeFormatError('truncated or invalid optional header size')
    magic = struct.unpack_from('<H', raw, opt)[0]
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise PeFormatError(f'unsupported optional header magic 0x{magic:x}; requires PE32+ (0x20b)')
    entry_rva = struct.unpack_from('<I', raw, opt + 16)[0]
    image_base = struct.unpack_from('<Q', raw, opt + 24)[0]
    section_alignment, file_alignment = struct.unpack_from('<II', raw, opt + 32)
    size_of_image, size_of_headers = struct.unpack_from('<II', raw, opt + 56)
    num_dirs = struct.unpack_from('<I', raw, opt + 108)[0]
    if num_dirs < 1 or num_dirs > 16:
        raise PeFormatError(f'unsupported NumberOfRvaAndSizes {num_dirs}')
    if opt_size != 112 + 8 * num_dirs:
        raise PeFormatError(f'optional header size {opt_size} inconsistent with {num_dirs} data directories')
    if not _power_of_two(section_alignment) or section_alignment < 0x1000:
        raise PeFormatError(f'invalid SectionAlignment 0x{section_alignment:x}')
    if not _power_of_two(file_alignment) or not 0x200 <= file_alignment <= 0x10000:
        raise PeFormatError(f'invalid FileAlignment 0x{file_alignment:x}')
    if section_alignment < file_alignment:
        raise PeFormatError('SectionAlignment smaller than FileAlignment')
    if image_base == 0 or image_base % 0x10000:
        raise PeFormatError(f'ImageBase 0x{image_base:x} is not 64K aligned')
    if size_of_image == 0 or size_of_image % section_alignment or size_of_image > MAX_MAPPED:
        raise PeFormatError(f'invalid SizeOfImage 0x{size_of_image:x}')
    if image_base + size_of_image > MASK64 + 1:
        raise PeFormatError('ImageBase + SizeOfImage overflows 64-bit address space')
    section_table = opt + opt_size
    if size_of_headers < section_table + 40 * nsec or size_of_headers % file_alignment or size_of_headers > len(raw):
        raise PeFormatError(f'invalid SizeOfHeaders 0x{size_of_headers:x}')
    if size_of_headers > size_of_image:
        raise PeFormatError('SizeOfHeaders exceeds SizeOfImage')
    if entry_rva == 0:
        raise PeFormatError('AddressOfEntryPoint is zero')
    if entry_rva >= size_of_image:
        raise PeFormatError('AddressOfEntryPoint outside SizeOfImage')

    sections: list[_Section] = []
    total_mapped = 0
    for i in range(nsec):
        sh = section_table + 40 * i
        name_raw = raw[sh:sh + 8].split(b'\0', 1)[0]
        if not name_raw or any(b < 0x20 or b > 0x7e for b in name_raw):
            raise PeFormatError(f'invalid section name bytes at index {i}')
        name = name_raw.decode('ascii')
        vsize, vaddr, raw_size, raw_ptr, _relptr, _lineptr, _nrel, _nline, schars = struct.unpack_from('<IIIIIIHHI', raw, sh + 8)
        if vaddr == 0 or vaddr % section_alignment:
            raise PeFormatError(f'section {name} VirtualAddress 0x{vaddr:x} is not aligned')
        if vaddr < _align_up(size_of_headers, section_alignment):
            raise PeFormatError(f'section {name} overlaps PE headers')
        if raw_size:
            if raw_ptr < size_of_headers or raw_ptr % file_alignment:
                raise PeFormatError(f'section {name} raw pointer 0x{raw_ptr:x} is misaligned')
            if raw_ptr + raw_size > len(raw):
                raise PeFormatError(f'section {name} raw data exceeds file')
        flags = 0
        if schars & IMAGE_SCN_MEM_READ:
            flags |= PF_R
        if schars & IMAGE_SCN_MEM_WRITE:
            flags |= PF_W
        if schars & IMAGE_SCN_MEM_EXECUTE:
            flags |= PF_X
        if not flags:
            raise PeFormatError(f'section {name} has no memory permissions')
        if flags & PF_W and flags & PF_X:
            raise PeFormatError(f'section {name} is writable and executable; unsupported')
        extent = max(vsize, raw_size)
        if extent == 0:
            raise PeFormatError(f'section {name} is empty')
        memsz = _align_up(extent, section_alignment)
        if vaddr + memsz > size_of_image:
            raise PeFormatError(f'section {name} exceeds SizeOfImage')
        total_mapped += memsz
        if total_mapped > MAX_MAPPED:
            raise PeFormatError('PE mapped image exceeds memory limit')
        buf = bytearray(memsz)
        if raw_size:
            buf[:raw_size] = raw[raw_ptr:raw_ptr + raw_size]
        sections.append(_Section(name, vaddr, memsz, raw_size, buf, flags))

    sections.sort(key=lambda s: s.rva)
    for a, b in zip(sections, sections[1:]):
        if a.rva + a.memsz > b.rva:
            raise PeFormatError(f'sections {a.name} and {b.name} overlap')

    entry_hit = [s for s in sections if s.flags & PF_X and s.rva <= entry_rva < s.rva + s.rawsz]
    if len(entry_hit) != 1:
        raise PeFormatError('AddressOfEntryPoint is not inside file-backed executable section data')
    mapping = _Mapping(sections)

    dirs = [struct.unpack_from('<II', raw, opt + 112 + 8 * i) for i in range(num_dirs)]
    for index in UNSUPPORTED_DIRS:
        if index < len(dirs) and (dirs[index][0] or dirs[index][1]):
            raise PeFormatError(f'unsupported {DIR_NAMES[index]} data directory is present')
    for index, (rva, size) in enumerate(dirs):
        if index in UNSUPPORTED_DIRS:
            continue
        if not rva and not size:
            continue
        if not rva or not size:
            raise PeFormatError(f'data directory {DIR_NAMES[index]} has inconsistent RVA/size')
        if rva + size > size_of_image:
            raise PeFormatError(f'data directory {DIR_NAMES[index]} exceeds SizeOfImage')
        mapping.find(rva, size, readable=True)

    if load_base is None:
        load_base = image_base
    if type(load_base) is not int or not 0 < load_base <= MASK64 or load_base % section_alignment:
        raise PeFormatError(f'invalid load base 0x{load_base!r}')
    if load_base + size_of_image > MASK64 + 1:
        raise PeFormatError('load base + SizeOfImage overflows 64-bit address space')

    reloc_rva, reloc_size = dirs[DIR_BASERELOC] if len(dirs) > DIR_BASERELOC else (0, 0)
    if chars & IMAGE_FILE_RELOCS_STRIPPED and (reloc_rva or reloc_size):
        raise PeFormatError('RELOCS_STRIPPED set but a base relocation directory is present')
    applied = 0
    if reloc_rva or reloc_size:
        if load_base != image_base and chars & IMAGE_FILE_RELOCS_STRIPPED:
            raise PeFormatError('image has relocations stripped; cannot load at non-preferred base')
        table = mapping.read(reloc_rva, reloc_size, readable=True)
        try:
            entries = pe_reloc.parse_reloc_table(table, image_size=size_of_image)
            applied = pe_reloc.apply_relocations(
                entries, resolve=mapping.resolve_buf,
                preferred_base=image_base, load_base=load_base, size_of_image=size_of_image)
        except pe_reloc.RelocationError as exc:
            raise PeFormatError(f'base relocation failure: {exc}') from exc
    elif load_base != image_base:
        raise PeFormatError(
            f'cannot load at non-preferred base 0x{load_base:x}: image has no base relocation directory')

    imp_rva, imp_size = dirs[DIR_IMPORT] if len(dirs) > DIR_IMPORT else (0, 0)
    raw_imports: tuple[_RawImport, ...] = ()
    if imp_rva or imp_size:
        raw_imports = _parse_imports(mapping, imp_rva, imp_size, size_of_image=size_of_image)

    imports: tuple[PeImport, ...] = ()
    if raw_imports:
        if bind_imports:
            if resolver is None:
                resolver = win32_imports.resolve_stub
            try:
                imports = _bind_imports(raw_imports, mapping, load_base=load_base,
                                        size_of_image=size_of_image, resolver=resolver)
            except win32_imports.UnmodeledImportError as exc:
                raise PeFormatError(str(exc)) from exc
        else:
            imports = tuple(PeImport(r.dll, r.name, r.ordinal, load_base + r.iat_rva, None) for r in raw_imports)

    segments = tuple(
        Segment(load_base + s.rva, bytes(s.buf[:s.rawsz]), s.memsz, s.flags) for s in sections)
    return PeImage(load_base + entry_rva, segments, image_base, load_base, size_of_image,
                   imports, applied)


def load_pe(path: str | Path, *, load_base: int | None = None, bind_imports: bool = True,
            resolver=None) -> PeImage:
    """Read a bounded PE file from disk and map it into a guest image."""
    with Path(path).open('rb') as f:
        raw = f.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise PeFormatError('PE exceeds file size limit')
    return load_pe_bytes(raw, load_base=load_base, bind_imports=bind_imports, resolver=resolver)
