"""Reference guest-memory semantics; not a host address-space or Linux loader."""
from __future__ import annotations
from dataclasses import dataclass
from .elf import Segment, PF_R, PF_W, PF_X

LIMIT = 1 << 64
MAX_MEMORY = 64 * 1024 * 1024
STACK_SIZE = 64 * 1024
STACK_TOP = 0x00007fff_ffff_0000
WIDTHS = (1, 2, 4, 8)
VIRTUAL_ARENA_LO=0x00006000_00000000
VIRTUAL_ARENA_SIZE=16*1024*1024
PAGE_SIZE=4096

class MemoryFault(ValueError):
    pass

@dataclass
class _Region:
    base: int
    data: bytearray
    flags: int
    @property
    def end(self) -> int:
        return self.base + len(self.data)

class GuestMemory:
    """Bounded byte mappings with checked permissions and model-only stack."""
    def __init__(self, segments: tuple[Segment, ...] | list[Segment], *, stack: bool = False):
        entries = list(segments)
        if stack:
            entries.append(Segment(STACK_TOP - STACK_SIZE, b'', STACK_SIZE, PF_R | PF_W))
        entries.sort(key=lambda s:s.vaddr)
        total = 0; previous_end = 0
        for s in entries:
            if not s.memsz or s.memsz < len(s.data) or not 0 <= s.vaddr < LIMIT or s.memsz > LIMIT - s.vaddr:
                raise MemoryFault('invalid region extent')
            if s.flags & PF_W and s.flags & PF_X:
                raise MemoryFault('writable executable region unsupported')
            if s.vaddr < previous_end:
                raise MemoryFault('overlapping guest regions')
            previous_end = s.vaddr + s.memsz; total += s.memsz
            if total > MAX_MEMORY:
                raise MemoryFault('guest memory limit exceeded')
        self._regions = [_Region(s.vaddr,bytearray(s.data)+bytearray(s.memsz-len(s.data)),s.flags) for s in entries]
        self.stack_lo = STACK_TOP-STACK_SIZE if stack else None
        self.stack_hi = STACK_TOP if stack else None
        self.rsp = self.stack_hi

    def _resolve(self, address: int, size: int, permission: int) -> tuple[_Region,int]:
        if not isinstance(address,int) or not isinstance(size,int) or address < 0 or address >= LIMIT or size <= 0 or size > LIMIT-address:
            raise MemoryFault(f'invalid range {address!r}+{size!r}')
        for r in self._regions:
            if r.base <= address < r.end and size <= r.end-address:
                if not r.flags & permission or (permission == PF_W and r.flags & PF_X):
                    raise MemoryFault(f'permission denied at 0x{address:x}')
                return r,address-r.base
        raise MemoryFault(f'unmapped or cross-region access 0x{address:x}+{size}')

    def map_zero_rw(self,address:int,size:int)->None:
        """Add a bounded zero-filled guest-only RW region in reserved arena."""
        if type(address) is not int or type(size) is not int or size<=0 or address%PAGE_SIZE or size%PAGE_SIZE or address<VIRTUAL_ARENA_LO or address+size>VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE:
            raise MemoryFault('invalid virtual mapping extent')
        if any(address<r.end and r.base<address+size for r in self._regions):
            raise MemoryFault('overlapping virtual mapping')
        if sum(len(r.data) for r in self._regions)+size>MAX_MEMORY:
            raise MemoryFault('guest memory limit exceeded')
        data=bytearray(size)
        self._regions.append(_Region(address,data,PF_R|PF_W))
        self._regions.sort(key=lambda r:r.base)

    def unmap_arena(self,address:int,size:int)->None:
        """Remove whole pages transactionally. Keep surviving allocation seams."""
        end=address+size
        if (size<=0 or address%PAGE_SIZE or size%PAGE_SIZE or address<VIRTUAL_ARENA_LO
                or end>VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE):
            raise MemoryFault('invalid virtual unmapping extent')
        keep=[]
        for r in self._regions:
            if r.end<=address or r.base>=end:
                keep.append(r)
                continue
            if r.base<address:keep.append(_Region(r.base,r.data[:address-r.base],r.flags))
            if r.end>end:keep.append(_Region(end,r.data[end-r.base:],r.flags))
        self._regions=keep

    def read(self,address:int,size:int)->bytes:
        r,i=self._resolve(address,size,PF_R)
        return bytes(r.data[i:i+size])

    def write(self,address:int,data:bytes)->None:
        if not isinstance(data,bytes): raise TypeError('write requires immutable bytes')
        r,i=self._resolve(address,len(data),PF_W)
        r.data[i:i+len(data)]=data

    def load_int(self,address:int,width:int)->int:
        if width not in WIDTHS: raise MemoryFault('unsupported integer width')
        return int.from_bytes(self.read(address,width),'little')

    def store_int(self,address:int,width:int,value:int)->None:
        if width not in WIDTHS: raise MemoryFault('unsupported integer width')
        if not isinstance(value,int): raise TypeError('integer value required')
        self.write(address,(value & ((1 << (8*width))-1)).to_bytes(width,'little'))

    def push64(self,value:int)->None:
        if self.rsp is None or self.stack_lo is None or self.stack_hi is None or not self.stack_lo+8 <= self.rsp <= self.stack_hi:
            raise MemoryFault('stack overflow or absent stack')
        new=self.rsp-8
        self.store_int(new,8,value)
        self.rsp=new

    def pop64(self)->int:
        if self.rsp is None or self.stack_lo is None or self.stack_hi is None or not self.stack_lo <= self.rsp <= self.stack_hi-8:
            raise MemoryFault('stack underflow or absent stack')
        value=self.load_int(self.rsp,8); self.rsp+=8
        return value
