"""Reference file policy: read-only guest opens under explicitly permitted directories.
No host descriptor or path is ever touched; the interpreter supplies file bytes.
"""
from __future__ import annotations
import hashlib
from .elf import PF_R,PF_W
from .memory import MemoryFault

MAX_OPEN_FILES=32
PATH_MAX=4096
MAX_IOVECS=16
MAX_READV=4*1024*1024
EBADF=-9;EACCES=-13;EFAULT=-14;EINVAL=-22;EMFILE=-24;ENOTTY=-25;ESPIPE=-29;ENAMETOOLONG=-36;ENOENT=-2
O_CLOEXEC=0o2000000
SEEK_SET,SEEK_CUR,SEEK_END=0,1,2
S_IFIFO=0o010000;S_IFREG=0o100000

def check_path(path,permitted_dirs):
    """None when the guest path is permitted, else -errno.

    Only absolute, component-normalized paths below a permitted directory pass.
    Relative paths would resolve against a host cwd and are never permitted.
    """
    if not path:return ENOENT
    if len(path)>=PATH_MAX:return ENAMETOOLONG
    if not path.startswith(b'/') or any(c in (b'',b'.',b'..') for c in path[1:].split(b'/')):return EACCES
    for d in permitted_dirs:
        base=d.encode()+b'/'
        if len(path)>len(base) and path.startswith(base):return None
    return EACCES

def stat_x86_64(mode,size,blocks,ino=1,blksize=4096,dev=1,nlink=1):
    """x86-64 ``struct stat`` (144 bytes) with zero time fields."""
    head=b''.join(v.to_bytes(8,'little') for v in (dev,ino,nlink))+(mode&0xffffffff).to_bytes(4,'little')+bytes(12)
    return head+bytes(8)+(size&(1<<64)-1).to_bytes(8,'little')+blksize.to_bytes(8,'little')+(blocks&(1<<64)-1).to_bytes(8,'little')+bytes(72)

def read_cstr(mem_read,addr,limit):
    """NUL-terminated guest string as bytes, without the NUL; MemoryFault if unterminated in mapped memory."""
    out=bytearray()
    while len(out)<limit:
        chunk=mem_read(addr+len(out),min(256,limit-len(out)))
        end=chunk.find(b'\0')
        if end>=0:return bytes(out)+chunk[:end]
        out+=chunk
    raise MemoryFault

def iovecs(memory,table,count,*,read_bytes,writable):
    """Validated (base,length) guest iovec list; every range is checked before any transfer."""
    memory._resolve(table,count*16,PF_R)
    raw=read_bytes(table,count*16);pairs=[];total=0
    for i in range(count):
        base=int.from_bytes(raw[i*16:i*16+8],'little');length=int.from_bytes(raw[i*16+8:i*16+16],'little')
        total+=length;pairs.append((base,length))
    for base,length in pairs:
        if length:memory._resolve(base,length,PF_W if writable else PF_R)
    return pairs,total

class VirtualFiles:
    """Open read-only file table for the reference interpreter; positions are guest file offsets."""
    def __init__(self,files=None,permitted_dirs=()):
        self.files=dict(files or {});self.permitted=tuple(permitted_dirs);self.open={};self.next_fd=3
    def is_open(self,fd):return fd in (0,1,2) or fd in self.open
    def open_permitted(self,path,flags,mode):
        err=check_path(path,self.permitted)
        if err is not None:return err
        # Read-only policy: any access mode or flag beyond O_CLOEXEC is refused.
        if flags&~O_CLOEXEC:return EACCES
        if path not in self.files:return ENOENT
        if len(self.open)>=MAX_OPEN_FILES:return EMFILE
        fd=self.next_fd;self.next_fd+=1;self.open[fd]=[path,0];return fd
    def close(self,fd):
        # The standard descriptors stay valid; closing them is a no-op success as on Linux.
        if fd in (0,1,2):return 0
        if fd not in self.open:return EBADF
        del self.open[fd];return 0
    def read(self,fd,count):
        """Bytes at the current position, or None for a descriptor that is not an open file."""
        if fd not in self.open:return None
        entry=self.open[fd];data=self.files[entry[0]][entry[1]:entry[1]+count]
        entry[1]+=len(data);return data
    def lseek(self,fd,off,whence):
        if fd in (0,1,2):return ESPIPE
        if fd not in self.open:return EBADF
        entry=self.open[fd];base={SEEK_SET:0,SEEK_CUR:entry[1],SEEK_END:len(self.files[entry[0]])}.get(whence&0xffffffff)
        if base is None:return EINVAL
        if off<(1<<63) and base+off<1<<63:entry[1]=base+off;return entry[1]
        return EINVAL
    def fstat(self,fd):
        if fd in (0,1,2):return stat_x86_64(S_IFIFO|0o600,0,0)
        if fd not in self.open:return None
        path=self.open[fd][0];size=len(self.files[path])
        ino=int.from_bytes(hashlib.sha256(path).digest()[:8],'little')&((1<<56)-1)
        return stat_x86_64(S_IFREG|0o644,size,(size+511)//512,ino=ino)

def read_file(files,fd,addr,count,store_bytes):
    """``read`` into a guest file descriptor; MemoryFault propagates as EFAULT by the caller."""
    if count>MAX_READV:return EINVAL
    data=files.read(fd,count)
    if data is None:return EBADF
    try:
        if data:store_bytes(addr,data)
    except MemoryFault:return EFAULT
    return len(data)

def readv_scatter(pairs,payload,store_bytes):
    """Split payload across validated iovecs; zero-length iovecs are skipped."""
    offset=0
    for base,length in pairs:
        chunk=payload[offset:offset+length]
        if chunk:store_bytes(base,chunk)
        offset+=len(chunk)
