"""Bounded Linux guest ABI *reference model*, not yet wired to the AOT runtime.

All addresses are synthetic guest integers. No host syscalls, filesystem,
network, clocks, random source, executable mappings, or subprocesses.
"""
from __future__ import annotations
from dataclasses import dataclass
from .elf import Segment, PF_R, PF_W, PF_X
from .memory import GuestMemory, MemoryFault, STACK_TOP, STACK_SIZE, MAX_MEMORY

PAGE = 4096
IO_LIMIT = 4 * 1024 * 1024
ARG_LIMIT = 16 * 1024
MAX_STRINGS = 128
ARENA_LO = 0x00006000_00000000
ARENA_SIZE = 16 * 1024 * 1024
AT_NULL, AT_PHDR, AT_PHENT, AT_PHNUM = 0, 3, 4, 5
AT_PAGESZ, AT_ENTRY, AT_RANDOM, AT_EXECFN = 6, 9, 25, 31
EINVAL, EBADF, ENOMEM, EFAULT = -22, -9, -12, -14

@dataclass(frozen=True, slots=True)
class EntryStack:
    base: int
    top: int
    sp: int
    initialized: bytes

def _u64(n):
    if type(n) is not int or not 0 <= n < (1 << 64):
        raise ValueError('invalid u64')
    return n.to_bytes(8, 'little')

def build_entry_stack(argv: tuple[bytes, ...], envp: tuple[bytes, ...], *,
                      entry: int, phdr: tuple[int, int, int] | None = None,
                      top: int = STACK_TOP, size: int = STACK_SIZE,
                      random_bytes: bytes = bytes(range(16))) -> EntryStack:
    """Construct ABI words and strings, leaving space below SP unused.
    
    PHDR triple, if supplied, must be validated against a readable file-backed
    ELF mapping by the future loader. Default AT_RANDOM is reproducible fixture
    data, NOT secret entropy or appropriate for process security.
    """
    if type(argv) is not tuple or type(envp) is not tuple or not argv:
        raise ValueError('explicit nonempty argv and envp tuple required')
    if len(argv) + len(envp) > MAX_STRINGS:
        raise ValueError('too many entry strings')
    if any(type(s) is not bytes or b'\0' in s for s in argv + envp):
        raise ValueError('entry strings must be NUL-free bytes')
    if sum(len(s) + 1 for s in argv + envp) > ARG_LIMIT:
        raise ValueError('entry strings exceed budget')
    if type(top) is not int or type(size) is not int or not PAGE <= size <= STACK_SIZE or not size <= top < (1 << 64) or top % 16:
        raise ValueError('invalid stack extent')
    if type(random_bytes) is not bytes or len(random_bytes) != 16:
        raise ValueError('AT_RANDOM requires exactly 16 bytes')
    _u64(entry)
    if phdr is not None:
        if type(phdr) is not tuple or len(phdr) != 3 or phdr[1] != 56 or not 1 <= phdr[2] <= 256 or phdr[0] == 0:
            raise ValueError('invalid PHDR metadata')
        for n in phdr: _u64(n)
        if phdr[0] + phdr[1] * phdr[2] >= 1 << 64:
            raise ValueError('PHDR overflow')
    base = top - size
    data = bytearray(size)
    cursor = top
    def place(raw):
        nonlocal cursor
        cursor -= len(raw)
        if cursor < base:
            raise ValueError('entry stack overflow')
        data[cursor-base:cursor-base+len(raw)] = raw
        return cursor
    ap = tuple(place(s+b'\0') for s in argv)
    ep = tuple(place(s+b'\0') for s in envp)
    rnd = place(random_bytes)
    aux = [(AT_PAGESZ, PAGE), (AT_ENTRY, entry),
           (AT_RANDOM, rnd), (AT_EXECFN, ap[0])]
    if phdr is not None:
        aux += list(zip((AT_PHDR, AT_PHENT, AT_PHNUM), phdr))
    aux.append((AT_NULL, 0))
    words = (len(ap), *ap, 0, *ep, 0, *(v for pair in aux for v in pair))
    packed = b''.join(map(_u64, words))
    sp = (cursor-len(packed)) & ~15
    if sp < base:
        raise ValueError('entry stack overflow')
    data[sp-base:sp-base+len(packed)] = packed
    return EntryStack(base, top, sp, bytes(data[sp-base:]))

class VirtualServices:
    """Deterministic fixture-only services.
    
    I/O is captured bytes; memory allocations are zero-filled bytearrays in a
    reserved synthetic arena. No host file descriptors or pointer casts.
    Anonymous map/unmap deliberately accepts an exact whole-region subset.
    """
    def __init__(self, segments: tuple[Segment, ...], *, stdin: bytes = b''):
        if type(stdin) is not bytes or len(stdin) > IO_LIMIT:
            raise ValueError('stdin exceeds fixture budget')
        if any(s.vaddr < ARENA_LO+ARENA_SIZE and ARENA_LO < s.vaddr+s.memsz for s in segments):
            raise ValueError('guest segments overlap virtual arena')
        self.memory = GuestMemory(segments)
        self._segments_size = sum(s.memsz for s in segments)
        self._maps: dict[int, bytearray] = {}
        self._next = ARENA_LO
        self._stdin = stdin
        self._input_at = 0
        self._out = bytearray()
        self._err = bytearray()

    @property
    def stdout(self): return bytes(self._out)
    @property
    def stderr(self): return bytes(self._err)

    @staticmethod
    def _check_range(addr, size):
        if type(addr) is not int or type(size) is not int or not 0 <= addr < 1 << 64 or not 0 <= size <= (1 << 64)-addr:
            raise MemoryFault('invalid range')

    def _resolve(self, addr, size):
        self._check_range(addr, size)
        for base, data in self._maps.items():
            if base <= addr < base+len(data) and size <= base+len(data)-addr:
                return data, addr-base
        if addr < ARENA_LO+ARENA_SIZE and ARENA_LO < addr+size:
            raise MemoryFault('unmapped anonymous memory')
        return None

    def read(self, addr, size):
        self._check_range(addr, size)
        if not size: return b''
        region = self._resolve(addr, size)
        if region is None: return self.memory.read(addr,size)
        data, offset = region
        return bytes(data[offset:offset+size])

    def write(self, addr, data):
        if type(data) is not bytes: raise TypeError('bytes required')
        self._check_range(addr,len(data))
        if not data: return
        region = self._resolve(addr,len(data))
        if region is None: self.memory.write(addr,data); return
        backing, offset = region
        backing[offset:offset+len(data)] = data

    def read_input(self, fd, addr, count):
        if fd != 0: return EBADF
        if type(count) is not int or not 0 <= count <= IO_LIMIT: return EINVAL
        data = self._stdin[self._input_at:self._input_at+count]
        if not data: return 0
        try: self.write(addr,data)
        except MemoryFault: return EFAULT
        self._input_at += len(data)
        return len(data)

    def write_output(self, fd, addr, count):
        if fd not in (1,2): return EBADF
        if type(count) is not int or not 0 <= count <= IO_LIMIT: return EINVAL
        if count > IO_LIMIT-len(self._out)-len(self._err): return ENOMEM
        if not count: return 0
        try: data = self.read(addr,count)
        except MemoryFault: return EFAULT
        (self._out if fd == 1 else self._err).extend(data)
        return len(data)

    def map_anonymous(self, length):
        if type(length) is not int or not 0 < length <= ARENA_SIZE: return EINVAL
        rounded = (length+PAGE-1) & ~(PAGE-1)
        if self._next+rounded > ARENA_LO+ARENA_SIZE or self._segments_size+sum(map(len,self._maps.values()))+rounded > MAX_MEMORY:
            return ENOMEM
        addr = self._next
        self._maps[addr] = bytearray(rounded)
        self._next += rounded
        return addr

    def unmap_anonymous(self, addr, length):
        if type(addr) is not int or type(length) is not int or not 0 < length <= ARENA_SIZE or addr % PAGE:
            return EINVAL
        data = self._maps.get(addr)
        if data is None or len(data) != (length+PAGE-1) & ~(PAGE-1):
            return EINVAL
        del self._maps[addr]
        return 0


def lift_x86_process(image, argv: tuple[bytes, ...], envp: tuple[bytes, ...] = (), *, allow_vector: bool = False, allow_linux_runtime: bool = False, allow_unsupported_traps: bool = False):
    """Opt in to fixture-only entry state for an admitted static x86-64 ELF.

    The supplied argv/envp are embedded at translation time, not forwarded
    from the native executable's host argument vector. No loader or TLS.
    """
    from dataclasses import replace
    from .ir import schema as ir
    from .x86_lifter import lift_x86_image
    if image.machine != 62:
        raise ValueError('entry stack bridge only supports x86-64 guest')
    program = lift_x86_image(image,linux_entry=True,allow_read=allow_linux_runtime,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime,allow_unsupported_traps=allow_unsupported_traps)
    if program.stack is None:
        raise ValueError('entry stack bridge requires a guest memory operation')
    s = build_entry_stack(argv, envp, entry=image.entry,
                          top=program.stack.top, size=program.stack.size, phdr=image.phdr)
    original = tuple(t for t in program.initial_regs if t[0] != 'rsp')
    program = replace(program, stack=replace(program.stack, initial=s.initialized),
                      initial_regs=original+(('rsp',s.sp,ir.mask(64)),))
    ir.validate(program)
    return program
