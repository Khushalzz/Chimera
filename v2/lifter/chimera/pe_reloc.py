"""PE32+ base relocation table parsing and bounded load-time application.

Only IMAGE_REL_BASED_DIR64 (10) and IMAGE_REL_BASED_HIGHLOW (3) are applied.
IMAGE_REL_BASED_ABSOLUTE (0) is accepted only as block padding.  Every other
relocation type is rejected explicitly; entries are never skipped silently.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct

IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_HIGHLOW = 3
IMAGE_REL_BASED_DIR64 = 10

MAX_RELOC_BLOCKS = 4096
MAX_RELOC_ENTRIES = 65536
PAGE = 4096
MASK64 = (1 << 64) - 1
_ENTRY_WIDTH = {IMAGE_REL_BASED_DIR64: 8, IMAGE_REL_BASED_HIGHLOW: 4}


class RelocationError(ValueError):
    """Explicit base relocation admission/application failure."""


@dataclass(frozen=True)
class RelocEntry:
    kind: int
    target_rva: int


def _uint(value, limit, what):
    if type(value) is not int or not 0 <= value <= limit:
        raise RelocationError(f'invalid {what}')


def parse_reloc_table(table: bytes, *, image_size: int) -> tuple[RelocEntry, ...]:
    """Parse and validate an IMAGE_DIRECTORY_ENTRY_BASERELOC blob.

    ``table`` is the directory bytes (not the whole file).  Page RVAs are
    required to be page aligned and every entry must stay inside the image.
    """
    if type(table) is not bytes:
        raise RelocationError('relocation table must be immutable bytes')
    if type(image_size) is not int or not PAGE <= image_size <= MASK64 or image_size % PAGE:
        raise RelocationError('invalid image size for relocation validation')
    if not table:
        return ()
    entries: list[RelocEntry] = []
    blocks = 0
    offset = 0
    while offset < len(table):
        if len(table) - offset < 8:
            raise RelocationError('truncated base relocation block header')
        page_rva, block_size = struct.unpack_from('<II', table, offset)
        blocks += 1
        if blocks > MAX_RELOC_BLOCKS:
            raise RelocationError('base relocation block limit exceeded')
        if block_size < 8 or block_size % 4:
            raise RelocationError(f'invalid base relocation block size {block_size}')
        if block_size > len(table) - offset:
            raise RelocationError('base relocation block exceeds directory size')
        if page_rva % PAGE:
            raise RelocationError(f'base relocation page RVA 0x{page_rva:x} is not page aligned')
        if page_rva + PAGE > image_size:
            raise RelocationError(f'base relocation page RVA 0x{page_rva:x} is outside the image')
        count = (block_size - 8) // 2
        for i in range(count):
            raw = struct.unpack_from('<H', table, offset + 8 + 2 * i)[0]
            kind, page_offset = raw >> 12, raw & 0xfff
            if kind == IMAGE_REL_BASED_ABSOLUTE:
                continue
            width = _ENTRY_WIDTH.get(kind)
            if width is None:
                raise RelocationError(
                    f'unsupported base relocation type {kind} at page RVA 0x{page_rva:x} offset 0x{page_offset:x}')
            target = page_rva + page_offset
            if target + width > image_size:
                raise RelocationError(f'base relocation target RVA 0x{target:x} outside image')
            entries.append(RelocEntry(kind, target))
            if len(entries) > MAX_RELOC_ENTRIES:
                raise RelocationError('base relocation entry limit exceeded')
        offset += block_size
    return tuple(entries)


def apply_relocations(entries, *, resolve, preferred_base: int, load_base: int,
                      size_of_image: int) -> int:
    """Apply parsed relocations into a mutable load-time image.

    ``resolve(rva, width)`` must return ``(mutable_buffer, offset)`` for the
    mapped section bytes covering the target; it must raise on unmapped
    targets.  Returns the number of applied (non-padding) entries.
    """
    _uint(preferred_base, MASK64, 'preferred base')
    _uint(load_base, MASK64, 'load base')
    _uint(size_of_image, MASK64, 'image size')
    if size_of_image == 0 or preferred_base + size_of_image > MASK64 + 1 or load_base + size_of_image > MASK64 + 1:
        raise RelocationError('image extent overflows 64-bit address space')
    delta = load_base - preferred_base
    applied = 0
    for entry in entries:
        if type(entry) is not RelocEntry:
            raise RelocationError('invalid relocation entry')
        width = _ENTRY_WIDTH.get(entry.kind)
        if width is None:
            raise RelocationError(f'unsupported relocation type {entry.kind}')
        _uint(entry.target_rva, MASK64, 'relocation target RVA')
        buf, off = resolve(entry.target_rva, width)
        if entry.kind == IMAGE_REL_BASED_DIR64:
            old = int.from_bytes(buf[off:off + 8], 'little')
            if not preferred_base <= old < preferred_base + size_of_image:
                raise RelocationError(
                    f'DIR64 relocation at RVA 0x{entry.target_rva:x} holds 0x{old:016x} '
                    f'outside preferred image [0x{preferred_base:x}, 0x{preferred_base + size_of_image:x})')
            new = (old + delta) & MASK64
            buf[off:off + 8] = new.to_bytes(8, 'little')
        else:  # IMAGE_REL_BASED_HIGHLOW
            old = int.from_bytes(buf[off:off + 4], 'little')
            if preferred_base + size_of_image <= (1 << 32) and not preferred_base <= old < preferred_base + size_of_image:
                raise RelocationError(
                    f'HIGHLOW relocation at RVA 0x{entry.target_rva:x} holds 0x{old:08x} '
                    f'outside preferred image [0x{preferred_base:x}, 0x{preferred_base + size_of_image:x})')
            new = old + delta
            if not 0 <= new <= 0xffffffff:
                raise RelocationError(
                    f'HIGHLOW relocation at RVA 0x{entry.target_rva:x} overflows 32 bits '
                    f'(old 0x{old:08x}, delta {delta})')
            buf[off:off + 4] = new.to_bytes(4, 'little')
        applied += 1
    return applied
