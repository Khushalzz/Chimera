"""Explicit bounded fixture-only virtual stdin; never reads a host fd."""
from .memory import MemoryFault

MAX_INPUT=4*1024*1024
EBADF,EINVAL,EFAULT=-9,-22,-14

class VirtualInput:
    def __init__(self,data:bytes):
        if type(data) is not bytes or len(data)>MAX_INPUT:
            raise ValueError('virtual stdin must be immutable bytes within 4 MiB')
        self._data=data
        self._cursor=0

    def take(self,count):
        """Consume and return up to count bytes; short only at end of input."""
        payload=self._data[self._cursor:self._cursor+count]
        self._cursor+=len(payload)
        return payload

    def read_into(self,fd,addr,count,write):
        # write must be a transactional GuestMemory-backed callback raising
        # MemoryFault on an invalid range; it is never a host pointer cast.
        if fd!=0:return EBADF
        if type(count) is not int or not 0<=count<=MAX_INPUT:return EINVAL
        payload=self._data[self._cursor:self._cursor+count]
        if not payload:return 0
        try:write(addr,payload)
        except MemoryFault:return EFAULT
        self._cursor+=len(payload)
        return len(payload)

    def needs_input(self):
        return self._cursor<len(self._data)

def input_for_program(p,data):
    from .ir.schema import Syscall
    needs_input=any(type(b.terminator) is Syscall and b.terminator.service in ('read','readv') for b in p.blocks)
    if needs_input and data is None:raise ValueError('virtual stdin read requires explicit input bytes')
    return VirtualInput(data if data is not None else b'')
