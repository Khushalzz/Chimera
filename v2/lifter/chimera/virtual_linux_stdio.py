"""A narrow deterministic stdio service policy; no host descriptors or paths."""
from .elf import PF_R,PF_W
from .memory import GuestMemory,MemoryFault

EBADF=-9
ENOMEM=-12
EACCES=-13
EFAULT=-14
EINVAL=-22
ENOTTY=-25
TIOCGWINSZ=0x5413
MAX_IOVECS=16
MAX_WRITEV=4*1024*1024

def open_denied(path,flags,mode):
    """Explicit denial policy; never dereferences a guest path."""
    return EACCES

def ioctl_nontty(fd,request,arg,is_open=lambda fd:fd in (0,1,2)):
    # Standard descriptors and explicitly opened files exist but are never terminals.
    if not is_open(fd):return EBADF
    if request!=TIOCGWINSZ:return EINVAL
    return ENOTTY

def poll_stdio(memory:GuestMemory,addr,count,timeout,*,read_bytes,store_bytes):
    """Only the secure-stdio check's three open synthetic descriptors.

    Read first six bytes of each pollfd; revents is output-only.
    The trusted callbacks preserve guest stack initialized-byte tracking.
    """
    if count!=3 or timeout!=0:return EINVAL
    try:
        memory._resolve(addr,24,PF_W)
        for i in range(3):memory._resolve(addr+8*i,6,PF_R)
        records=tuple(read_bytes(addr+8*i,6) for i in range(3))
        for i,rec in enumerate(records):
            if int.from_bytes(rec[:4],'little',signed=True)!=i or rec[4:6]!=b'\0\0':return EINVAL
        store_bytes(addr,b''.join(rec+b'\0\0' for rec in records))
    except MemoryFault:return EFAULT
    return 0

def writev_stdio(memory:GuestMemory,fd,table,count,remaining,*,read_bytes):
    """Return (result, immutable snapshot); caller appends only on success.
    
    The modeled order is fd, count, table, checked sum, all payload ranges,
    payload initializedness, remaining output budget. No partial output.
    """
    if fd not in (1,2):return EBADF,b''
    if type(count) is not int or not 0<=count<=MAX_IOVECS:return EINVAL,b''
    if not count:return 0,b''
    try:
        memory._resolve(table,count*16,PF_R)
        raw=read_bytes(table,count*16)
        pairs=[];total=0
        for i in range(count):
            base=int.from_bytes(raw[i*16:i*16+8],'little')
            length=int.from_bytes(raw[i*16+8:i*16+16],'little')
            if length>MAX_WRITEV-total:return EINVAL,b''
            total+=length;pairs.append((base,length))
        for base,length in pairs:
            if length:memory._resolve(base,length,PF_R)
        # Snapshot only after all ranges and aggregate length are validated.
        parts=[read_bytes(base,length) for base,length in pairs if length]
        if total>remaining:return ENOMEM,b''
        return total,b''.join(parts)
    except MemoryFault:return EFAULT,b''
