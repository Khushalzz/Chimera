"""Synthetic single-thread Linux TLS fixture model, not a syscall dispatcher.

No host register, thread, VM, pointer or filesystem is accessed. Nothing here
constructs a libc TCB or admits binaries with PT_TLS for execution.
"""
from __future__ import annotations
from .elf import Segment,PF_R,PF_W
from .memory import GuestMemory,MemoryFault

ARCH_SET_FS=0x1002
ARCH_GET_FS=0x1003
EINVAL=-22
EFAULT=-14
USER_LIMIT=1<<47
MAX_TLS=4*1024*1024
FIXTURE_TID=1

def _addr(n):
    return type(n) is int and 0<=n<USER_LIMIT

def template_segment(metadata,dest:int)->Segment:
    """Return a bounded RW template copy descriptor; caller owns placement.

    Accepts the fields of the inspection-only TLSMetadata record. Revalidates
    every field, copies only provided image bytes and describes zero-filled
    memory tail. This does not construct a TCB, choose an FS base, or allocate.
    """
    try:
        va,off,filesz,memsz,align,image=(metadata.vaddr,metadata.file_offset,
            metadata.filesz,metadata.memsz,metadata.align,metadata.image)
    except AttributeError as exc:
        raise ValueError('invalid TLS descriptor') from exc
    if not all(type(n) is int for n in (va,off,filesz,memsz,align)):
        raise ValueError('invalid TLS descriptor')
    if not _addr(va) or not 0<=off<1<<64 or not 0<memsz<=MAX_TLS or not 0<=filesz<=memsz or memsz>USER_LIMIT-va or filesz>(1<<64)-off:
        raise ValueError('invalid TLS template extent')
    if type(image) is not bytes or len(image)!=filesz:
        raise ValueError('invalid TLS image bytes')
    if not 1<=align<=MAX_TLS or align&(align-1) or off%align!=va%align:
        raise ValueError('invalid TLS alignment')
    if not _addr(dest) or memsz>USER_LIMIT-dest or dest%align!=va%align:
        raise ValueError('invalid template placement')
    return Segment(dest,image,memsz,PF_R|PF_W)

class VirtualLinuxTLS:
    """One guest-local FS base and clear_child_tid address; no real threads.

    This deliberately restricted fixture contract is stricter than Linux:
    nonzero FS base must refer to readable guest memory, address arithmetic
    cannot wrap, and nonzero TID-registration pointers must be writable.
    """
    def __init__(self,memory:GuestMemory):
        if type(memory) is not GuestMemory:raise TypeError('GuestMemory required')
        self._memory=memory
        self._fs_base=0
        self._clear_child_tid=0

    @property
    def fs_base(self):return self._fs_base

    @property
    def clear_child_tid(self):return self._clear_child_tid

    def _check(self,addr,width,permission):
        if not _addr(addr) or width>USER_LIMIT-addr:raise MemoryFault('invalid virtual user address')
        # Non-mutating permission/extent validation; no actual pointer escapes.
        self._memory._resolve(addr,width,permission)

    def arch_prctl(self,command,arg,*,store_bytes=None):
        if type(command) is not int:return EINVAL
        if command==ARCH_SET_FS:
            if not _addr(arg):return EINVAL
            if arg:
                try:self._check(arg,1,PF_R)
                except MemoryFault:return EFAULT
            self._fs_base=arg
            return 0
        if command==ARCH_GET_FS:
            try:
                self._check(arg,8,PF_W)
                sink=self._memory.write if store_bytes is None else store_bytes
                sink(arg,self._fs_base.to_bytes(8,'little'))
            except MemoryFault:return EFAULT
            return 0
        return EINVAL

    def set_tid_address(self,addr):
        if not _addr(addr):return EFAULT
        if addr:
            try:self._check(addr,4,PF_W)
            except MemoryFault:return EFAULT
        self._clear_child_tid=addr
        # No writes occur on registration, and no exit/futex behavior exists.
        return FIXTURE_TID

    def fs_address(self,offset:int,width:int)->int:
        if not self._fs_base:raise MemoryFault('virtual FS base is unset')
        if type(offset) is not int or not -(1<<63)<=offset<(1<<63) or type(width) is not int or width not in (1,2,4,8):
            raise MemoryFault('invalid virtual FS operand')
        addr=self._fs_base+offset
        try:
            self._check(addr,width,PF_R)
            return addr
        except MemoryFault as exc:
            raise MemoryFault('invalid virtual FS read') from exc

    def write_fs(self,offset:int,width:int,value:int)->None:
        if type(value) is not int or not 0<=value<(1<<(8*width)):raise MemoryFault('invalid virtual FS write value')
        addr=self.fs_base+offset if self._fs_base else 0
        if not self._fs_base or not _addr(addr) or width>USER_LIMIT-addr:raise MemoryFault('invalid virtual FS write')
        self._check(addr,width,PF_W)
        self._memory.store_int(addr,width,value)

    def read_fs(self,offset:int,width:int)->int:
        return self._memory.load_int(self.fs_address(offset,width),width)
