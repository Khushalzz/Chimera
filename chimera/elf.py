"""Strict, bounded ELF64 reader for static x86-64 demonstration fixtures."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import struct

PF_X, PF_W, PF_R = 1, 2, 4
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_TLS = 1, 2, 3, 7
MAX_FILE = 16 * 1024 * 1024
MAX_MEMORY = 64 * 1024 * 1024
MAX_PHDR = 256
U64_LIMIT = 1 << 64
_EHDR = struct.Struct('<16sHHIQQQIHHHHHH')
_PHDR = struct.Struct('<IIQQQQQQ')

@dataclass(frozen=True)
class Segment:
    vaddr: int
    data: bytes
    memsz: int
    flags: int

@dataclass(frozen=True)
class ElfImage:
    entry: int
    segments: tuple[Segment, ...]
    machine: int = 62

    def read_exec(self, addr: int, max_bytes: int) -> bytes:
        """Read at most max_bytes from one file-backed executable segment."""
        if max_bytes < 0:
            raise ValueError('negative executable read length')
        for seg in self.segments:
            if seg.flags & PF_X and seg.vaddr <= addr < seg.vaddr + len(seg.data):
                pos = addr - seg.vaddr
                return seg.data[pos:pos + max_bytes]
        raise ValueError(f'address 0x{addr:x} is not file-backed executable memory')


def load_elf(path: str | Path, *, machine: int = 62) -> ElfImage:
    """Read a little-endian x86-64 ET_EXEC ELF; no loader, relocations or execution."""
    if machine not in (62,183): raise ValueError('unsupported static ELF architecture')
    with Path(path).open('rb') as f:
        raw = f.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError('ELF exceeds file size limit')
    if len(raw) < _EHDR.size:
        raise ValueError('truncated ELF header')
    (ident, typ, actual_machine, version, entry, phoff, shoff, flags,
     ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = _EHDR.unpack_from(raw)
    if ident[:4] != b'\x7fELF' or ident[4:7] != b'\x02\x01\x01':
        raise ValueError('requires ELF64 little-endian version 1')
    if typ != 2 or actual_machine != machine or version != 1:
        raise ValueError(('requires static x86-64 ET_EXEC' if machine==62 else 'requires static AArch64 ET_EXEC')+'; PIE and other architectures unsupported')
    if ident[7] not in (0, 3) or flags != 0:
        raise ValueError('unsupported ELF ABI')
    if ehsize != _EHDR.size or phentsize != _PHDR.size or not 1 <= phnum <= MAX_PHDR:
        raise ValueError('invalid ELF/program header sizes or count')
    if phoff < ehsize or phoff + phnum * phentsize > len(raw):
        raise ValueError('program headers outside file')
    if shoff:
        if shentsize != 64 or not shnum or shoff < ehsize or shoff + shnum * shentsize > len(raw):
            raise ValueError('unsupported or invalid section header table')
        if shstrndx >= shnum:
            raise ValueError('invalid section name index')
    elif shnum or shstrndx:
        raise ValueError('section table declared without offset')
    segments: list[Segment] = []
    memory = 0
    for n in range(phnum):
        kind, flags, off, addr, _phys, filesz, memsz, align = _PHDR.unpack_from(raw, phoff + n * phentsize)
        if kind in (PT_DYNAMIC, PT_INTERP, PT_TLS):
            raise ValueError('dynamic linking and TLS are unsupported')
        if kind != PT_LOAD:
            continue
        if (flags & PF_W) and (flags & PF_X):
            raise ValueError('writable-executable segments are unsupported')
        if filesz > memsz or off > len(raw) or filesz > len(raw) - off:
            raise ValueError('invalid segment file/memory bounds')
        if addr + memsz > U64_LIMIT:
            raise ValueError('segment address overflow')
        if align > 1 and ((align & (align - 1)) or (off % align != addr % align)):
            raise ValueError('invalid segment alignment')
        if not memsz:
            continue
        memory += memsz
        if memory > MAX_MEMORY:
            raise ValueError('ELF exceeds memory size limit')
        segments.append(Segment(addr, raw[off:off + filesz], memsz, flags))
    segments.sort(key=lambda seg: seg.vaddr)
    for a, b in zip(segments, segments[1:]):
        if a.vaddr + a.memsz > b.vaddr:
            raise ValueError('overlapping loadable segments')
    image = ElfImage(entry, tuple(segments), actual_machine)
    if machine==183:
        if entry%4 or len(image.read_exec(entry,4))!=4: raise ValueError("invalid aligned AArch64 entry")
    else: image.read_exec(entry, 1)
    return image


def load_arm_elf(path):return load_elf(path,machine=183)
def load_supported_elf(path):
    with Path(path).open('rb') as f:h=f.read(20)
    if len(h)<20 or h[:7]!=b'\x7fELF\x02\x01\x01':raise ValueError('requires ELF64 little-endian version 1')
    machine=struct.unpack_from('<H',h,18)[0]
    return load_elf(path,machine=machine)
