"""Machine-code size fitness for independently proven, standalone regions.

Emits an isolated relocatable object through the exact DBT lowering/ABI.
No MCJIT function is resolved or executed, no guest Program is modified.
Only isolated .text (or x86-64 LLVM .ltext) footprint is compared; latency is never inferred.
"""
from dataclasses import dataclass
from hashlib import sha256
import struct
from . import schema as ir
from .regions import extract_regions
from .region_dispatch import prepare_region
from ..dbt import GuestState,_compile

EH=struct.Struct('<16sHHIQQQIHHHHHH')
SH=struct.Struct('<IIQQQQIIQQ')
SY=struct.Struct('<IBBHQQ')
MACH={'x86_64':62,'aarch64':183,'riscv64':243}
MAX_OBJECT=16*1024*1024

@dataclass(frozen=True)
class Fitness:
    status:str
    baseline_bytes:int=0
    candidate_bytes:int=0
    baseline_sha256:str=''
    candidate_sha256:str=''
    reason:str=''
    target:str=''

def isolated_text(blob,triple):
    """Require one bounded executable section and no code relocations.

    Strict ELF64 ET_REL parser; .eh_frame/debug/data relocations are not
    included in the isolated text footprint. The one intended block
    function must be defined inside the executable section.
    """
    if type(blob) is not bytes or not EH.size<=len(blob)<=MAX_OBJECT:raise ValueError('invalid object size')
    ident,kind,mach,ver,entry,phoff,shoff,flags,ehsize,phsize,phnum,shsize,shnum,shstr=EH.unpack_from(blob)
    if ident[:7]!=b'\x7fELF\x02\x01\x01' or kind!=1 or ver!=1 or ehsize!=EH.size or MACH.get(triple.split('-')[0])!=mach:raise ValueError('expected matching little-endian ELF64 relocatable object')
    if entry!=0 or phoff!=0 or phnum!=0:raise ValueError('unexpected executable program headers')
    if shsize!=SH.size or not 1<=shnum<=4096 or not 0<shstr<shnum or shoff<EH.size or shoff+shnum*shsize>len(blob):raise ValueError('section table bounds')
    rows=[SH.unpack_from(blob,shoff+i*shsize) for i in range(shnum)]
    if any(rows[0]):raise ValueError('invalid null section')
    def data(row):
        off,size=row[4:6]
        if off>len(blob) or size>len(blob)-off:raise ValueError('section data bounds')
        return blob[off:off+size]
    def string(table,off):
        if not 0<=off<len(table):raise ValueError('invalid string offset')
        end=table.find(b'\0',off)
        if end<0:raise ValueError('unterminated object string')
        return table[off:end]
    if rows[shstr][1]!=3:raise ValueError('invalid section name table')
    names=data(rows[shstr])
    if not names or names[0]!=0 or names[-1]!=0:raise ValueError('invalid section name strings')
    codes=[]
    for i,row in enumerate(rows):
        nameoff,typ,sflags,_,_,size,link,info,align,entsize=row
        name=string(names,nameoff)
        if typ!=8:data(row) # NOBITS has no file data
        if align and align&(align-1):raise ValueError('invalid section alignment')
        if typ in (4,9):
            required=24 if typ==4 else 16
            if not 0<link<shnum or rows[link][1]!=2 or not 0<info<shnum or entsize!=required or size%required:raise ValueError('invalid relocation table')
        if sflags&4 and size:
            normal=name==b'.text' or name.startswith(b'.text.')
            large=(name==b'.ltext' or name.startswith(b'.ltext.')) and mach==MACH['x86_64']
            if typ!=1 or not sflags&2 or not(normal or large):raise ValueError('unexpected executable section')
            codes.append((i,data(row),large))
    if len(codes)!=1:raise ValueError('expected one isolated executable section')
    text_index,code,large=codes[0]
    if any(r[1] in (4,9) and r[7]==text_index and r[5] for r in rows):raise ValueError('unresolved executable relocations')
    matches=0
    for row in rows:
        if row[1]!=2:continue
        link,entsize=row[6],row[9]
        if not 0<link<shnum or rows[link][1]!=3 or entsize!=SY.size or row[5]%SY.size:raise ValueError('invalid symbol table')
        names=data(rows[link]);symbols=data(row)
        for off in range(0,len(symbols),SY.size):
            nameoff,info,other,index,value,size=SY.unpack_from(symbols,off)
            if string(names,nameoff)==b'chimera_block':
                if info&15!=2 or index!=text_index or not 0<size<=len(code) or value>len(code)-size:raise ValueError('invalid block function symbol')
                if large and (value!=0 or size!=len(code)):raise ValueError('large text function must cover entire executable section')
                matches+=1
    if matches!=1:raise ValueError('expected exactly one chimera_block function symbol')
    return code

def compare_text(a,b,*,target=''):
    if type(a) is not bytes or type(b) is not bytes or not a or not b:raise ValueError('empty/non-byte text')
    status='MACHINE_IDENTICAL' if a==b else ('SIZE_IMPROVEMENT_ONLY' if len(b)<len(a) else ('SIZE_REGRESSION' if len(b)>len(a) else 'MACHINE_DIFFERENT_SIZE_EQUAL'))
    return Fitness(status,len(a),len(b),sha256(a).hexdigest(),sha256(b).hexdigest(),'latency not measured',target)

def measure_region_object(program,head,*,timeout_ms=5000):
    """Re-derive exact verified plan; compare same compiler ABI without JIT."""
    ir.validate(program)
    plan=prepare_region(program,head,timeout_ms=timeout_ms)
    if plan is None:return Fitness('UNSUPPORTED',reason='no proven candidate')
    region=next(r for r in extract_regions(program) if r.flattened.key==head)
    if plan.candidate.key!=head or type(plan.candidate.terminator) is not ir.Goto or plan.candidate.terminator!=region.flattened.terminator:return Fitness('UNSUPPORTED',reason='candidate changed control')
    indices={b.key:i for i,b in enumerate(sorted(program.blocks,key=lambda b:b.key))}
    state=GuestState(program)
    try:
        a,ta=_compile(region.flattened,state,indices,emit_object=True)
        b,tb=_compile(plan.candidate,state,indices,emit_object=True)
        if ta!=tb:return Fitness('UNSUPPORTED',reason='target mismatch')
        return compare_text(isolated_text(a,ta),isolated_text(b,tb),target=ta)
    except (ValueError,RuntimeError,OSError) as exc:return Fitness('UNSUPPORTED',reason=str(exc))
    finally:state.close()
