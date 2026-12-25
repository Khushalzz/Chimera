"""Bounded, offline format metadata; not an executable loader or validator."""
from __future__ import annotations
from dataclasses import dataclass,asdict
import argparse,json,os,stat,struct,sys
from pathlib import Path

class MetadataError(ValueError): pass
@dataclass(frozen=True)
class BinaryMetadata:
    format:str
    architectures:tuple[str,...]
    abi:str
    kind:str
    bits:int|None
    endian:str|None

ELF_MACHINES={3:('x86',32),8:('mips',None),20:('ppc',32),21:('ppc64',64),22:('s390x',64),40:('arm',32),62:('x86_64',64),183:('aarch64',64),243:('riscv',None),258:('loongarch64',64)}
PE_MACHINES={0x14c:('x86',32),0x8664:('x86_64',64),0x1c4:('arm',32),0xaa64:('aarch64',64),0x5064:('riscv64',64)}
MACH_CPUS={7:('x86',32),0x01000007:('x86_64',64),12:('arm',32),0x0100000c:('aarch64',64),18:('ppc',32),0x01000012:('ppc64',64)}
APK_ARCHES={'armeabi':'arm','armeabi-v7a':'arm','arm64-v8a':'aarch64','x86':'x86','x86_64':'x86_64','riscv64':'riscv64'}

def _need(f,offset,count,size):
    if offset<0 or count<0 or offset>size or count>size-offset: raise MetadataError('metadata range outside file')
    f.seek(offset);data=f.read(count)
    if len(data)!=count: raise MetadataError('truncated metadata')
    return data

def _elf(f,size,ident):
    if len(ident)<16 or ident[4] not in (1,2) or ident[5] not in (1,2) or ident[6]!=1:raise MetadataError('invalid ELF identification')
    bits=32 if ident[4]==1 else 64; endian,p=('little','<') if ident[5]==1 else ('big','>')
    fmt=struct.Struct(p+('16sHHIIIIIHHHHHH' if bits==32 else '16sHHIQQQIHHHHHH'))
    _,kind,machine,version,_,phoff,shoff,_,ehsize,phentsize,phnum,shentsize,shnum,_=fmt.unpack(_need(f,0,fmt.size,size))
    if version!=1 or ehsize!=fmt.size or kind not in (1,2,3,4):raise MetadataError('invalid or unsupported ELF header')
    if phnum==0xffff or (phnum and (phoff<ehsize or phentsize!=(32 if bits==32 else 56) or phnum*phentsize>size-phoff)):raise MetadataError('invalid ELF program header table')
    if shoff and (not shnum or shoff<ehsize or shentsize!=(40 if bits==32 else 64) or shnum*shentsize>size-shoff):raise MetadataError('invalid ELF section table')
    if not shoff and shnum:raise MetadataError('ELF section table missing')
    arch,expected=ELF_MACHINES.get(machine,(f'unknown-elf-{machine}',None))
    if expected and expected!=bits:raise MetadataError('ELF architecture/class mismatch')
    if machine==243:arch+=str(bits)
    elif machine==8:arch={(32,'little'):'mipsel',(32,'big'):'mips',(64,'little'):'mips64el',(64,'big'):'mips64'}[(bits,endian)]
    elif machine==21 and endian=='little':arch='ppc64le'
    abi={0:'System V (OS unspecified)',3:'GNU/Linux hint',9:'FreeBSD hint'}.get(ident[7],f'ELF OSABI {ident[7]}')
    return BinaryMetadata('ELF',(arch,),abi,{1:'relocatable',2:'executable',3:'shared object or PIE',4:'core dump'}[kind],bits,endian)

def _pe(f,size):
    dos=_need(f,0,64,size);offset=struct.unpack_from('<I',dos,60)[0]
    if offset<64 or offset>16*1024*1024:raise MetadataError('invalid PE header offset')
    h=_need(f,offset,24,size)
    if h[:4]!=b'PE\0\0':raise MetadataError('invalid PE signature')
    machine,sections,_,_,_,opt_len,characteristics=struct.unpack_from('<HHIIIHH',h,4)
    if not 1<=sections<=96 or not 70<=opt_len<=4096 or not characteristics&2:raise MetadataError('invalid PE image header')
    opt=_need(f,offset+24,opt_len,size);magic=struct.unpack_from('<H',opt)[0]
    if magic not in (0x10b,0x20b):raise MetadataError('unsupported PE optional header')
    bits=32 if magic==0x10b else 64
    if opt_len<(96 if bits==32 else 112) or sections*40>size-(offset+24+opt_len):raise MetadataError('truncated PE image/section headers')
    arch,expected=PE_MACHINES.get(machine,(f'unknown-pe-{machine}',None))
    if expected and expected!=bits:raise MetadataError('PE architecture/class mismatch')
    subsystem=struct.unpack_from('<H',opt,68)[0]
    abi={1:'Windows native subsystem hint',2:'Windows GUI hint',3:'Windows console hint',10:'EFI application hint',11:'EFI boot-service driver hint',12:'EFI runtime driver hint'}.get(subsystem,f'PE subsystem {subsystem}')
    return BinaryMetadata('PE',(arch,),abi,'DLL' if characteristics&0x2000 else 'executable',bits,'little')

THIN={bytes.fromhex('feedface'):('>',32),bytes.fromhex('cefaedfe'):('<',32),bytes.fromhex('feedfacf'):('>',64),bytes.fromhex('cffaedfe'):('<',64)}
FAT={bytes.fromhex('cafebabe'):('>',32),bytes.fromhex('bebafeca'):('<',32),bytes.fromhex('cafebabf'):('>',64),bytes.fromhex('bfbafeca'):('<',64)}
def _mach_thin(f,offset,extent,total):
    magic=_need(f,offset,4,total)
    if magic not in THIN:raise MetadataError('invalid Mach-O slice')
    p,bits=THIN[magic];n=32 if bits==64 else 28
    if extent<n:raise MetadataError('truncated Mach-O header')
    cpu,_,typ,ncmds,sizeofcmds,_=struct.unpack_from(p+'6I',_need(f,offset,n,total),4)
    if ncmds>16384 or sizeofcmds>4*1024*1024 or sizeofcmds>extent-n or ncmds*8>sizeofcmds:raise MetadataError('invalid Mach-O load command bounds')
    cmds=_need(f,offset+n,sizeofcmds,total);pos=0
    for _ in range(ncmds):
        if len(cmds)-pos<8:raise MetadataError('truncated Mach-O load command')
        _,length=struct.unpack_from(p+'II',cmds,pos)
        if length<8 or length%4 or length>len(cmds)-pos:raise MetadataError('invalid Mach-O load command length')
        pos+=length
    if pos!=sizeofcmds:raise MetadataError('Mach-O load command count mismatch')
    arch,expected=MACH_CPUS.get(cpu,(f'unknown-mach-{cpu}',None))
    if expected and expected!=bits:raise MetadataError('Mach-O architecture/class mismatch')
    return cpu,BinaryMetadata('Mach-O',(arch,),'Darwin family (OS unspecified)',{1:'object',2:'executable',6:'dylib',8:'bundle'}.get(typ,f'Mach file type {typ}'),bits,'little' if p=='<' else 'big')

def _mach(f,size,magic):
    if magic in THIN:return _mach_thin(f,0,size,size)[1]
    p,bits=FAT[magic];count=struct.unpack(p+'I',_need(f,4,4,size))[0]
    if not 1<=count<=32:raise MetadataError('invalid Mach universal slice count')
    entry=struct.Struct(p+('IIQQII' if bits==64 else 'IIIII'))
    entries=_need(f,8,count*entry.size,size);end=8+len(entries);ranges=[];arches=[]
    for i in range(count):
        cpu,_,off,extent,align,*_=entry.unpack_from(entries,i*entry.size)
        if off<end or extent<28 or off>size or extent>size-off or align>31 or off%(1<<align):raise MetadataError('invalid Mach universal slice bounds')
        actual,meta=_mach_thin(f,off,extent,size)
        if actual!=cpu:raise MetadataError('Mach universal CPU mismatch')
        ranges.append((off,off+extent));arches.extend(meta.architectures)
    ranges.sort()
    if any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])):raise MetadataError('overlapping Mach slices')
    return BinaryMetadata('Mach-O',tuple(dict.fromkeys(arches)),'Darwin family (OS unspecified)','universal',None,None)

def _apk(f,size):
    # Central directory only. No ZIP64, multidisk or decompression/extraction.
    tailoff=max(0,size-(65535+22));tail=_need(f,tailoff,size-tailoff,size);marker=tail.rfind(b'PK\x05\x06')
    if marker<0 or len(tail)-marker<22:raise MetadataError('missing ZIP central directory')
    disk,cdisk,disk_entries,entries,cdsize,cdoff,comment=struct.unpack_from('<4H2IH',tail,marker+4)
    if marker+22+comment!=len(tail) or disk or cdisk or disk_entries!=entries or not 1<=entries<=4096:raise MetadataError('invalid ZIP directory')
    if cdsize>4*1024*1024 or cdoff+cdsize!=tailoff+marker:raise MetadataError('invalid/oversized ZIP directory')
    directory=_need(f,cdoff,cdsize,size);pos=0;manifests=0;arch=set();seen=set();ranges=[]
    for _ in range(entries):
        if len(directory)-pos<46 or directory[pos:pos+4]!=b'PK\x01\x02':raise MetadataError('invalid ZIP directory entry')
        flags,method=struct.unpack_from('<HH',directory,pos+8)
        compressed,uncompressed=struct.unpack_from('<II',directory,pos+20)
        namelen,extralen,commentlen,diskno=struct.unpack_from('<4H',directory,pos+28)
        localoff=struct.unpack_from('<I',directory,pos+42)[0];stop=pos+46+namelen+extralen+commentlen
        if not 1<=namelen<=4096 or stop>len(directory) or diskno or 0xffffffff in (compressed,uncompressed,localoff) or localoff+30>cdoff:raise MetadataError('invalid ZIP entry')
        rawname=directory[pos+46:pos+46+namelen]
        try:name=rawname.decode('utf-8' if flags&0x800 else 'cp437')
        except UnicodeError as exc:raise MetadataError('invalid ZIP name') from exc
        if '\0' in name or name in seen:raise MetadataError('ambiguous ZIP filename')
        seen.add(name);local=_need(f,localoff,30,size)
        if local[:4]!=b'PK\x03\x04' or struct.unpack_from('<HH',local,6)!=(flags,method):raise MetadataError('invalid ZIP local header')
        localnamelen,localextra=struct.unpack_from('<HH',local,26);datapos=localoff+30+localnamelen+localextra
        if localnamelen!=namelen or datapos+compressed>cdoff or _need(f,localoff+30,localnamelen,size)!=rawname:raise MetadataError('ZIP local header mismatch or invalid data extent')
        ranges.append((localoff,datapos+compressed))
        if name=='AndroidManifest.xml':
            if flags&1 or uncompressed==0:raise MetadataError('empty/encrypted manifest')
            manifests+=1
        components=name.split('/')
        if len(components)==3 and components[0]=='lib' and components[2].endswith('.so') and components[1] in APK_ARCHES:arch.add(APK_ARCHES[components[1]])
        pos=stop
    ranges.sort()
    if any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])):raise MetadataError('overlapping ZIP records')
    if pos!=len(directory) or manifests!=1:raise MetadataError('not an Android APK metadata layout')
    return BinaryMetadata('APK',tuple(sorted(arch)),'Android (native ABI inferred from filenames only)','archive',None,None)

def classify_binary(path:str|Path)->BinaryMetadata:
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):raise MetadataError('input must be a regular file')
        ident=_need(f,0,min(16,st.st_size),st.st_size)
        if ident.startswith(b'\x7fELF'):return _elf(f,st.st_size,ident)
        if ident.startswith(b'MZ'):return _pe(f,st.st_size)
        if ident[:4] in THIN or ident[:4] in FAT:return _mach(f,st.st_size,ident[:4])
        if ident.startswith(b'PK\x03\x04'):return _apk(f,st.st_size)
        raise MetadataError('unrecognized binary format')

def main(argv=None):
    p=argparse.ArgumentParser(description='Inspect binary-format metadata without executing it');p.add_argument('input',type=Path)
    a=p.parse_args(argv)
    try:print(json.dumps(asdict(classify_binary(a.input)),indent=2));return 0
    except (OSError,MetadataError) as exc:print(f'chimera: {exc}',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
