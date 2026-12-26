"""Strict, bounded ELF64 reader for static x86-64 demonstration fixtures."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import struct

PF_X, PF_W, PF_R = 1, 2, 4
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_PHDR, PT_TLS = 1, 2, 3, 6, 7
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
    phdr: tuple[int,int,int] | None = None
    phdr_issue: str | None = None
    # Explicit loader metadata only; PT_LOAD mappings are unchanged.
    tls: TLSMetadata | None = None

    def read_exec(self, addr: int, max_bytes: int) -> bytes:
        """Read at most max_bytes from one file-backed executable segment."""
        if max_bytes < 0:
            raise ValueError('negative executable read length')
        for seg in self.segments:
            if seg.flags & PF_X and seg.vaddr <= addr < seg.vaddr + len(seg.data):
                pos = addr - seg.vaddr
                return seg.data[pos:pos + max_bytes]
        raise ValueError(f'address 0x{addr:x} is not file-backed executable memory')


@dataclass(frozen=True)
class TLSMetadata:
    vaddr: int
    file_offset: int
    filesz: int
    memsz: int
    align: int
    image: bytes

@dataclass(frozen=True)
class StaticELFMetadata:
    entry: int
    machine: int
    phdr: tuple[int,int,int] | None
    phdr_issue: str | None
    tls: TLSMetadata | None


def _parse_elf(path: str | Path, *, machine: int, inspect_tls: bool):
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
    loads=[]; phdr_records=[]; tls_record=None
    table_size=phnum*phentsize
    for n in range(phnum):
        kind, flags, off, addr, _phys, filesz, memsz, align = _PHDR.unpack_from(raw, phoff + n * phentsize)
        if kind in (PT_DYNAMIC, PT_INTERP) or (kind==PT_TLS and not inspect_tls):
            raise ValueError('dynamic linking and TLS are unsupported')
        if kind==PT_PHDR:
            phdr_records.append((flags,off,addr,filesz,memsz))
        if kind==PT_TLS:
            if tls_record is not None:raise ValueError('duplicate PT_TLS')
            if not 0<memsz<=MAX_MEMORY or filesz>memsz or off>len(raw) or filesz>len(raw)-off or memsz>U64_LIMIT-addr:
                raise ValueError('invalid PT_TLS extent')
            if align>MAX_MEMORY or (align>1 and ((align&(align-1)) or off%align!=addr%align)):
                raise ValueError('invalid PT_TLS alignment')
            tls_record=(addr,off,filesz,memsz,max(1,align))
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
        loads.append((flags,off,addr,filesz,memsz))
    segments.sort(key=lambda seg: seg.vaddr)
    for a, b in zip(segments, segments[1:]):
        if a.vaddr + a.memsz > b.vaddr:
            raise ValueError('overlapping loadable segments')
    # Derive the actual guest VA from a unique readable file-backed PT_LOAD.
    # Require the whole table in one mapping, not just its first byte.
    candidates=[addr+phoff-off for flags,off,addr,filesz,_ in loads
                if flags&PF_R and off<=phoff and phoff+table_size<=off+filesz]
    phdr=None; issue=None
    if len(candidates)!=1:
        issue='missing readable file-backed program header table' if not candidates else 'ambiguous program header table mapping'
    elif not 0<candidates[0] or candidates[0]+table_size>U64_LIMIT:
        issue='invalid program header virtual address'
    elif phdr_records:
        flags,off,va,sized,mem=phdr_records[0]
        if len(phdr_records)!=1 or not(flags&PF_R) or (off,va,sized,mem)!=(phoff,candidates[0],table_size,table_size):
            issue='inconsistent PT_PHDR descriptor'
    if issue is None:phdr=(candidates[0],phentsize,phnum)
    tls=None
    if tls_record is not None:
        addr,off,filesz,memsz,align=tls_record
        # PT_TLS is a template, not a new mapping. If there are initialized
        # bytes they must belong to a unique readable load segment with the
        # same file/guest offset relation. Zero-file-size TLS has no template.
        if filesz:
            backed=[1 for flags,lo,va,sz,_ in loads if flags&PF_R and lo<=off and off+filesz<=lo+sz and addr==va+off-lo]
            if len(backed)!=1:raise ValueError('PT_TLS template is not uniquely readable/file-backed')
        tls=TLSMetadata(addr,off,filesz,memsz,align,raw[off:off+filesz])
    image = ElfImage(entry, tuple(segments), actual_machine, phdr, issue)
    if machine==183:
        if entry%4 or len(image.read_exec(entry,4))!=4: raise ValueError("invalid aligned AArch64 entry")
    else: image.read_exec(entry, 1)
    return image,tls


def load_elf(path: str | Path, *, machine: int = 62, allow_tls_metadata: bool = False) -> ElfImage:
    """Static admission; TLS requires explicit x86 metadata opt-in.

    Only validated PT_LOAD bytes are mapped. The guest runtime initializes
    its own TLS; no synthetic thread pointer or TCB is created here.
    """
    if type(allow_tls_metadata) is not bool:raise ValueError('invalid TLS metadata opt-in')
    if allow_tls_metadata and machine!=62:raise ValueError('TLS metadata load requires static x86-64')
    image,tls=_parse_elf(path,machine=machine,inspect_tls=allow_tls_metadata)
    if tls is None:return image
    if image.phdr is None:raise ValueError('TLS metadata load requires uniquely readable PHDR table')
    if tls.memsz>4*1024*1024 or tls.align>4*1024*1024:
        raise ValueError('TLS template exceeds bounded runtime metadata limit')
    return ElfImage(image.entry,image.segments,image.machine,image.phdr,image.phdr_issue,tls)


def inspect_static_elf(path: str | Path, *, machine: int = 62) -> StaticELFMetadata:
    """Opt-in metadata-only static ELF inspection; cannot provide an ElfImage."""
    image,tls=_parse_elf(path,machine=machine,inspect_tls=True)
    return StaticELFMetadata(image.entry,image.machine,image.phdr,image.phdr_issue,tls)


def load_arm_elf(path):return load_elf(path,machine=183)
def load_supported_elf(path,*,allow_tls_metadata=False):
    with Path(path).open('rb') as f:h=f.read(20)
    if len(h)<20 or h[:7]!=b'\x7fELF\x02\x01\x01':raise ValueError('requires ELF64 little-endian version 1')
    machine=struct.unpack_from('<H',h,18)[0]
    return load_elf(path,machine=machine,allow_tls_metadata=allow_tls_metadata)
