"""Opt-in reference-only virtual Linux service state, no host syscalls."""
from .memory import GuestMemory,MemoryFault,VIRTUAL_ARENA_LO,VIRTUAL_ARENA_SIZE,PAGE_SIZE
from .virtual_linux_tls import VirtualLinuxTLS,EINVAL
ENOMEM=-12

class VirtualLinuxRuntime(VirtualLinuxTLS):
    def __init__(self,memory:GuestMemory):
        super().__init__(memory)
        self._next=VIRTUAL_ARENA_LO

    def mmap_anon(self,addr,length,prot,flags,fd,offset):
        # Narrow subset: exact private anonymous read-write, no hints, no
        # executable or file-backed mappings, no privileged host operation.
        if any(type(x) is not int for x in (addr,length,prot,flags,fd,offset)):
            return EINVAL
        if (addr,prot,flags,fd,offset)!=(0,3,0x22,(1<<64)-1,0) or not 0<length<=VIRTUAL_ARENA_SIZE:
            return EINVAL
        size=(length+PAGE_SIZE-1)&~(PAGE_SIZE-1)
        if self._next+size>VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE:return ENOMEM
        try:self._memory.map_zero_rw(self._next,size)
        except (MemoryFault,MemoryError):return ENOMEM
        addr=self._next;self._next+=size
        return addr

    def munmap(self,addr,length):
        # No address reuse. Unmapping holes succeeds inside the reserved arena.
        if type(addr) is not int or type(length) is not int or length<=0:return EINVAL
        size=(length+PAGE_SIZE-1)&~(PAGE_SIZE-1)
        try:self._memory.unmap_arena(addr,size)
        except MemoryFault:return EINVAL
        except MemoryError:return ENOMEM
        return 0
