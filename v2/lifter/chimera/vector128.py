"""Typed bounded v128 reference slice for benign SSE2/NEON operations.

Vector registers are fully defined or absent; lane 0 is least-significant,
memory byte 0. No arbitrary machine code execution or ELF SIMD admission.
"""
from __future__ import annotations
from dataclasses import dataclass
from itertools import islice
import re
from .memory import GuestMemory

LANES=(8,16,32,64)
BITWISE=('and','or','xor')
class UnsupportedVector(ValueError):pass

@dataclass(frozen=True,slots=True)
class V128:
    data:bytes
    def __post_init__(self):
        if type(self.data) is not bytes or len(self.data)!=16:
            raise UnsupportedVector('v128 requires exactly 16 immutable bytes')
    @classmethod
    def from_lanes(cls,width,values):
        if type(width) is not int or width not in LANES:raise UnsupportedVector('invalid lane width')
        values=tuple(islice(values,128//width+1))
        if len(values)!=128//width or any(type(v) is not int or not 0<=v<1<<width for v in values):
            raise UnsupportedVector('invalid lane count/value')
        return cls(b''.join(v.to_bytes(width//8,'little') for v in values))
    def lanes(self,width):
        if type(width) is not int or width not in LANES:raise UnsupportedVector('invalid lane width')
        n=width//8;return tuple(int.from_bytes(self.data[i:i+n],'little') for i in range(0,16,n))

def binary(op,a,b,width=128):
    if type(a) is not V128 or type(b) is not V128:raise UnsupportedVector('expected v128 operands')
    if op in BITWISE:
        if type(width) is not int or width not in (*LANES,128):raise UnsupportedVector('invalid bitwise width')
        left=int.from_bytes(a.data,'little');right=int.from_bytes(b.data,'little')
        v={'and':lambda:left&right,'or':lambda:left|right,'xor':lambda:left^right}[op]()
        return V128(v.to_bytes(16,'little'))
    if op not in ('add','sub') or type(width) is not int or width not in LANES:
        raise UnsupportedVector('unsupported lane operation')
    m=(1<<width)-1
    return V128.from_lanes(width,((x+y if op=='add' else x-y)&m for x,y in zip(a.lanes(width),b.lanes(width))))

def movd_from_gpr(value):
    """Legacy MOVD xmm,r32: use low 32 bits of defined canonical GPR; zero high 96."""
    if type(value) is not int or not 0<=value<1<<64:
        raise UnsupportedVector('MOVD needs a fully defined uint64 GPR model')
    return V128((value&0xffffffff).to_bytes(4,'little')+bytes(12))

def unpack_low_bytes(a,b):
    """Legacy PUNPCKLBW: interleave only the low 8 bytes of old dst and src."""
    if type(a) is not V128 or type(b) is not V128:raise UnsupportedVector('expected v128 operands')
    return V128(bytes(v for i in range(8) for v in (a.data[i],b.data[i])))

def _check_shuffle(value,imm):
    if type(value) is not V128 or type(imm) is not int or not 0<=imm<=255:
        raise UnsupportedVector('shuffle needs v128 and literal imm8')

def shuffle_low_words(value,imm):
    """PSHUFLW: low four 16-bit selections; source high four words unchanged."""
    _check_shuffle(value,imm)
    lanes=value.lanes(16)
    return V128.from_lanes(16,tuple(lanes[(imm>>(2*i))&3] for i in range(4))+lanes[4:])

def shuffle_dwords(value,imm):
    """PSHUFD: four 32-bit selections from source, replaces the whole vector."""
    _check_shuffle(value,imm)
    lanes=value.lanes(32)
    return V128.from_lanes(32,(lanes[(imm>>(2*i))&3] for i in range(4)))

XMM=re.compile(r'xmm(?:[0-9]|1[0-5])\Z')
VREG=re.compile(r'v(?:[0-9]|[12][0-9]|3[01])\Z')
NEON=re.compile(r'v(?:[0-9]|[12][0-9]|3[01])\.(16b|8h|4s|2d)\Z')
QREG=re.compile(r'q(?:[0-9]|[12][0-9]|3[01])\Z')
X86BASE=r'(?:rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|r(?:[89]|1[0-5]))'
GPR32=dict(zip(
    ('eax','ebx','ecx','edx','esi','edi','ebp','esp',*(f'r{i}d' for i in range(8,16))),
    ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp',*(f'r{i}' for i in range(8,16)))))
ARMBASE=r'(?:x(?:[0-9]|[12][0-9]|30)|sp)'
SSEMEM=re.compile(r'xmmword ptr \[('+X86BASE+r')\]\Z')
ARMMEM=re.compile(r'\[('+ARMBASE+r')\]\Z')
SSEOPS={'paddb':('add',8),'paddw':('add',16),'paddd':('add',32),'paddq':('add',64),'psubb':('sub',8),'psubw':('sub',16),'psubd':('sub',32),'psubq':('sub',64),'pand':('and',128),'por':('or',128),'pxor':('xor',128)}
ARR_WIDTH={'16b':8,'8h':16,'4s':32,'2d':64}

@dataclass(frozen=True,slots=True)
class VectorInstruction:
    op:str
    dst:str|None=None
    lhs:str|None=None
    rhs:str|None=None
    width:int=128
    base:str|None=None
    alignment:int=1
    scalar:str|None=None
    imm:int|None=None
    def __post_init__(self):
        def family(r):
            if type(r) is not str:return None
            if XMM.fullmatch(r):return 'sse2'
            if VREG.fullmatch(r):return 'neon'
            return None
        if type(self.width) is not int or type(self.alignment) is not int or self.alignment not in (1,16):
            raise UnsupportedVector('invalid vector type/alignment')
        if self.op!='movd' and self.scalar is not None:raise UnsupportedVector('unexpected scalar operand')
        if self.op not in ('shuflw','shufd') and self.imm is not None:raise UnsupportedVector('unexpected immediate')
        if self.op=='movd':
            if family(self.dst)!='sse2' or type(self.scalar) is not str or self.scalar not in GPR32.values() or self.lhs is not None or self.rhs is not None or self.base is not None or self.width!=32 or self.alignment!=1 or self.imm is not None:
                raise UnsupportedVector('invalid legacy MOVD form')
        elif self.op=='unpacklo8':
            if family(self.dst)!='sse2' or self.dst!=self.lhs or family(self.rhs)!='sse2' or self.width!=8 or self.base is not None or self.alignment!=1:
                raise UnsupportedVector('invalid legacy PUNPCKLBW form')
        elif self.op in ('shuflw','shufd'):
            if family(self.dst)!='sse2' or family(self.lhs)!='sse2' or self.rhs is not None or self.base is not None or self.alignment!=1 or self.width!=(16 if self.op=='shuflw' else 32) or type(self.imm) is not int or not 0<=self.imm<=255:
                raise UnsupportedVector('invalid legacy immediate shuffle form')
        elif self.op in ('add','sub',*BITWISE):
            f=family(self.dst);allowed=LANES if self.op in ('add','sub') else (*LANES,128)
            if not f or family(self.lhs)!=f or family(self.rhs)!=f or self.width not in allowed or self.base is not None or self.alignment!=1:
                raise UnsupportedVector('invalid vector binary form')
        elif self.op=='move':
            f=family(self.dst)
            if not f or family(self.lhs)!=f or self.rhs is not None or self.base is not None or self.width!=128 or self.alignment!=1:
                raise UnsupportedVector('invalid vector move form')
        elif self.op in ('load','store'):
            f=family(self.dst if self.op=='load' else self.lhs);b=X86BASE if f=='sse2' else ARMBASE
            if not f or type(self.base) is not str or not re.fullmatch(b,self.base) or self.rhs is not None or self.width!=128 or (self.op=='load' and self.lhs is not None) or (self.op=='store' and self.dst is not None) or (f=='neon' and self.alignment!=1):
                raise UnsupportedVector('invalid vector memory form')
        else:raise UnsupportedVector('unknown vector operation')

def decode_sse2_text(mnemonic,operands):
    """Map exact Capstone Intel-syntax forms, not a general assembler."""
    mn=mnemonic.lower();args=[a.strip().lower() for a in operands.split(',')]
    if mn in ('pshuflw','pshufd'):
        if len(args)!=3 or not XMM.fullmatch(args[0]) or not XMM.fullmatch(args[1]) or not re.fullmatch(r'(?:0x[0-9a-f]+|[0-9]+)',args[2]) or len(args[2])>4:
            raise UnsupportedVector('unsupported legacy immediate shuffle')
        imm=int(args[2],16 if args[2].startswith('0x') else 10)
        return VectorInstruction('shuflw' if mn=='pshuflw' else 'shufd',args[0],args[1],width=16 if mn=='pshuflw' else 32,imm=imm)
    if len(args)!=2:raise UnsupportedVector('expected exactly two SSE2 operands')
    d,s=args
    if mn=='movd' and XMM.fullmatch(d) and s in GPR32:
        return VectorInstruction('movd',dst=d,width=32,scalar=GPR32[s])
    if mn=='punpcklbw' and XMM.fullmatch(d) and XMM.fullmatch(s):
        return VectorInstruction('unpacklo8',d,d,s,8)
    if mn in SSEOPS and XMM.fullmatch(d) and XMM.fullmatch(s):
        op,w=SSEOPS[mn];return VectorInstruction(op,d,d,s,w)
    if mn in ('movdqa','movdqu'):
        align=16 if mn=='movdqa' else 1
        if XMM.fullmatch(d) and XMM.fullmatch(s):return VectorInstruction('move',d,s)
        source=SSEMEM.fullmatch(s);dest=SSEMEM.fullmatch(d)
        if XMM.fullmatch(d) and source:return VectorInstruction('load',dst=d,base=source.group(1),alignment=align)
        if dest and XMM.fullmatch(s):return VectorInstruction('store',lhs=s,base=dest.group(1),alignment=align)
    raise UnsupportedVector(f'unsupported SSE2 form {mn} {operands}')

def decode_neon_text(mnemonic,operands):
    mn=mnemonic.lower();args=[a.strip().lower() for a in operands.split(',')]
    if mn in ('add','sub','and','orr','eor') and len(args)==3:
        matches=[NEON.fullmatch(a) for a in args]
        if all(matches) and len({m.group(1) for m in matches})==1:
            arrangement=matches[0].group(1);width=ARR_WIDTH[arrangement]
            if mn in ('and','orr','eor') and arrangement!='16b':raise UnsupportedVector('bitwise NEON requires full .16b form')
            op={'orr':'or','eor':'xor'}.get(mn,mn);regs=[a.split('.')[0] for a in args]
            return VectorInstruction(op,*regs,width)
    if mn in ('ldr','str') and len(args)==2 and QREG.fullmatch(args[0]):
        m=ARMMEM.fullmatch(args[1])
        if m:
            v='v'+args[0][1:]
            if mn=='ldr':return VectorInstruction('load',dst=v,base=m.group(1))
            return VectorInstruction('store',lhs=v,base=m.group(1))
    raise UnsupportedVector(f'unsupported NEON form {mn} {operands}')

def decode_program(code,isa):
    """Decode bounded known vector-only bytes exactly; fail on gaps/extra forms."""
    if type(code) is not bytes or not 1<=len(code)<=256:raise UnsupportedVector('invalid slice size')
    try:from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
    except ImportError as exc:raise UnsupportedVector('Capstone decoder unavailable') from exc
    if isa=='sse2':cap=Cs(CS_ARCH_X86,CS_MODE_64);lower=decode_sse2_text
    elif isa=='neon':cap=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN);lower=decode_neon_text
    else:raise UnsupportedVector('unknown vector ISA')
    result=[];pos=0
    for ins in cap.disasm(code,0):
        if ins.address!=pos or not ins.size or len(result)>=64:raise UnsupportedVector('decoder gap or instruction budget')
        result.append(lower(ins.mnemonic,ins.op_str));pos+=ins.size
    if pos!=len(code):raise UnsupportedVector('undecoded bytes')
    return tuple(result)

def execute_slice(ops,regs,gprs,memory:GuestMemory):
    """Reference execution; architecture flags unaffected; copies register map.

    GuestMemory permissions/ranges enforced; earlier stores remain if later
    effects fault. This is a small reference slice, not a process sandbox.
    """
    if type(ops) is not tuple or len(ops)>64:raise UnsupportedVector('invalid operation budget')
    state=dict(regs)
    def read(name):
        value=state.get(name)
        if type(value) is not V128:raise UnsupportedVector(f'undefined vector register {name}')
        return value
    def address(op):
        addr=gprs.get(op.base)
        if type(addr) is not int or not 0<=addr<=(1<<64)-16:raise UnsupportedVector('invalid or undefined memory base')
        if addr%op.alignment:raise UnsupportedVector('vector alignment fault')
        return addr
    for ins in ops:
        if type(ins) is not VectorInstruction:raise UnsupportedVector('invalid operation')
        if ins.op=='load':state[ins.dst]=V128(memory.read(address(ins),16))
        elif ins.op=='store':memory.write(address(ins),read(ins.lhs).data)
        elif ins.op=='move':state[ins.dst]=read(ins.lhs)
        elif ins.op=='movd':state[ins.dst]=movd_from_gpr(gprs.get(ins.scalar))
        elif ins.op=='unpacklo8':state[ins.dst]=unpack_low_bytes(read(ins.lhs),read(ins.rhs))
        elif ins.op=='shuflw':state[ins.dst]=shuffle_low_words(read(ins.lhs),ins.imm)
        elif ins.op=='shufd':state[ins.dst]=shuffle_dwords(read(ins.lhs),ins.imm)
        elif ins.op in ('add','sub',*BITWISE):state[ins.dst]=binary(ins.op,read(ins.lhs),read(ins.rhs),ins.width)
        else:raise UnsupportedVector('unsupported vector operation')
    return state
