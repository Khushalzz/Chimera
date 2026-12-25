"""Bounded Linux AArch64 guest ELF frontend."""
from collections import deque
from dataclasses import dataclass
import struct
from .elf import PF_R,PF_W
from .memory import STACK_TOP,STACK_SIZE
from .ir import schema as ir
REGS=tuple(f'x{i}' for i in range(31))+('sp',)
MASK=(1<<64)-1;STACK_LO=STACK_TOP-STACK_SIZE;MAX_CONTEXTS=100000
class UnsupportedARM(ValueError):pass
@dataclass(frozen=True)
class Facts:
    defined:frozenset[str]=frozenset()
    zf:bool=False
    x8:int|None=None
    def join(self,o):return Facts(self.defined&o.defined,self.zf and o.zf,self.x8 if self.x8==o.x8 else None)
    def put(self,r,v=None):return Facts(self.defined|{r},self.zf,v if r=='x8' else self.x8)
    def flags(self,k):return Facts(self.defined,k,self.x8)
def sext(n,w):return n-(1<<w) if n&(1<<(w-1)) else n
def decode(image,pc):
    if pc&3:raise UnsupportedARM('unaligned A64 instruction')
    try:raw=image.read_exec(pc,4)
    except ValueError as exc:raise UnsupportedARM('outside executable bytes') from exc
    if len(raw)!=4:raise UnsupportedARM('truncated A64 instruction')
    return struct.unpack('<I',raw)[0]
class Builder:
    def __init__(self):self.ops=[];self.next_id=0
    def value(self,w):
        v=ir.Value(self.next_id,w);self.next_id+=1;return v
    def const(self,v,w=64):return ir.Const(v&ir.mask(w),w)
    def read(self,r,w=64):
        v=self.value(w);self.ops.append(ir.ReadReg(v,r));return v
    def write(self,r,v):self.ops.append(ir.WriteReg(r,v,'replace' if v.ty==64 else 'zero_extend'))
    def invert(self,v):
        out=self.value('bool');self.ops.append(ir.BoolNot(out,v));return out
    def binary(self,op,a,b,w,flags=False):
        out=self.value(w);fs=()
        if flags:fs=tuple((n,self.value('bool')) for n in ('zero','sign','carry' if op=='add' else 'borrow','overflow'))
        self.ops.append(ir.Alu(out,op,a,b,fs))
        if flags:
            f=dict(fs);c=f['carry'] if op=='add' else self.invert(f['borrow'])
            for name,v in (('SF',f['sign']),('ZF',f['zero']),('CF',c),('OF',f['overflow'])):self.ops.append(ir.WriteFlag(name,v))
        return out
def lower(word,pc,ctx,facts):
    b=Builder();w=64 if word>>31 else 32;rd=word&31;rn=(word>>5)&31;rm=(word>>16)&31;nxt=(pc+4)&MASK;key=ir.Key(pc,ctx)
    def fail(msg):raise UnsupportedARM(f'0x{pc:x}: {msg} (0x{word:08x})')
    def name(n,mode):
        if n<31:return f'x{n}'
        if mode=='sp':return 'sp'
        if mode=='zero':return None
        fail('register 31 unsupported in this mode')
    def read(n,width,mode='zero'):
        r=name(n,mode)
        if r is None:return b.const(0,width),0
        if r=='sp' and width!=64:fail('32-bit SP read unsupported')
        if r not in facts.defined:fail(f'undefined guest register {r}')
        c=facts.x8 if r=='x8' else None
        return b.read(r,width),None if c is None else c&ir.mask(width)
    def write(n,v,c=None,mode='zero'):
        r=name(n,mode)
        if r is None:return facts
        if r=='sp' and v.ty!=64:fail('32-bit SP write unsupported')
        b.write(r,v);return facts.put(r,None if c is None else c&ir.mask(v.ty))
    def block(term,edges,needs=False):return ir.Block(key,tuple(b.ops),term),edges,needs
    def go(f,needs=False):return block(ir.Goto(ir.Key(nxt,ctx)),[(nxt,ctx,f)],needs)
    def calc(op,a,c):
        if a is None or c is None:return None
        return {'add':lambda:a+c,'sub':lambda:a-c,'and':lambda:a&c,'or':lambda:a|c,'xor':lambda:a^c}[op]()&ir.mask(w)
    if word==0xd503201f:return go(facts)
    if word==0xd65f03c0:
        if not ctx:fail('return without statically approved continuation')
        if 'x30' not in facts.defined:fail('undefined link register')
        dest,newctx=ctx[-1],ctx[:-1];return block(ir.LinkRet(ir.Key(dest,newctx),dest,'x30'),[(dest,newctx,facts)])
    if word&0xfc000000==0x94000000:
        if len(ctx)>=ir.MAX_CONTEXT:fail('static call depth exceeded (recursion unsupported)')
        dest=(pc+sext(word&0x3ffffff,26)*4)&MASK;newctx=ctx+(nxt,)
        return block(ir.LinkCall(ir.Key(dest,newctx),nxt,'x30'),[(dest,newctx,facts.put('x30'))])
    if word&0xfc000000==0x14000000:
        dest=(pc+sext(word&0x3ffffff,26)*4)&MASK
        return block(ir.Goto(ir.Key(dest,ctx)),[(dest,ctx,facts)])
    if word&0xff000010==0x54000000:
        cond=word&15
        if cond not in (0,1,2,3) or not facts.zf:fail('only EQ/NE/HS/LO with defined NZCV supported')
        dest=(pc+sext((word>>5)&0x7ffff,19)*4)&MASK
        v=b.value('bool');b.ops.append(ir.ReadFlag(v,'ZF' if cond in (0,1) else 'CF'))
        if cond in (1,3):v=b.invert(v)
        return block(ir.Branch(v,ir.Key(dest,ctx),ir.Key(nxt,ctx)),[(dest,ctx,facts),(nxt,ctx,facts)])
    if word==0xd4000001:
        if facts.x8 not in (64,93) or 'x8' not in facts.defined:fail('only statically resolved Linux ARM write(64)/exit(93)')
        a,_=read(0,64)
        if facts.x8==93:return block(ir.Exit(a),[])
        c,_=read(1,64);d,_=read(2,64);after=facts.put('x0').flags(False)
        return block(ir.Syscall('write',(a,c,d),'x0',ir.Key(nxt,ctx),(),(),ir.FLAGS),[(nxt,ctx,after)],True)
    if word&0x1fe0fc00==0x0b000000:
        op='sub' if word&(1<<30) else 'add';sets=bool(word&(1<<29))
        a,av=read(rn,w);c,cv=read(rm,w);f=write(rd,b.binary(op,a,c,w,sets),calc(op,av,cv))
        return go(f.flags(True) if sets else f)
    if word&0x1f800000==0x11000000:
        op='sub' if word&(1<<30) else 'add';sets=bool(word&(1<<29));imm=(word>>10)&0xfff
        if word&(1<<22):imm<<=12
        if rd==31 and not sets and (rn!=31 or w!=64 or imm%16):fail('only 16-byte-aligned immediate SP updates supported')
        a,av=read(rn,w,'sp');v=b.binary(op,a,b.const(imm,w),w,sets)
        f=write(rd,v,calc(op,av,imm),'zero' if sets else 'sp');return go(f.flags(True) if sets else f)
    # ADR/ADRP signed PC-relative byte/page offset.
    if word&0x1f000000==0x10000000:
        offset=sext((((word>>5)&0x7ffff)<<2)|((word>>29)&3),21)
        v=(((pc&~0xfff)+(offset<<12)) if word&(1<<31) else pc+offset)&MASK
        return go(write(rd,b.const(v,64),v))
    if word&0x7f800000==0x12800000:
        hw=(word>>21)&3
        if w==32 and hw>1:fail('invalid MOVN shift')
        v=(~(((word>>5)&0xffff)<<(16*hw)))&ir.mask(w)
        return go(write(rd,b.const(v,w),v))
    if word&0x7e000000==0x34000000:
        dest=(pc+sext((word>>5)&0x7ffff,19)*4)&MASK
        a,_=read(rd,w);z=b.value('bool');v=b.value(w);b.ops.append(ir.Alu(v,'sub',a,b.const(0,w),(('zero',z),)))
        if word&(1<<24):z=b.invert(z)
        return block(ir.Branch(z,ir.Key(dest,ctx),ir.Key(nxt,ctx)),[(dest,ctx,facts),(nxt,ctx,facts)])
    if word&0x1fe0fc00==0x0a000000:
        opc=(word>>29)&3
        if opc==3:fail('ANDS/flag-setting logical unsupported')
        op=('and','or','xor')[opc];a,av=read(rn,w);c,cv=read(rm,w)
        return go(write(rd,b.binary(op,a,c,w),calc(op,av,cv)))
    if word&0x7f800000 in (0x52800000,0x72800000):
        hw=(word>>21)&3
        if w==32 and hw>1:fail('invalid 32-bit MOV wide shift')
        shift=16*hw;imm=((word>>5)&0xffff)<<shift
        if word&0x7f800000==0x52800000:return go(write(rd,b.const(imm,w),imm))
        old,ov=read(rd,w);field=0xffff<<shift
        v=b.binary('or',b.binary('and',old,b.const(~field,w),w),b.const(imm,w),w)
        return go(write(rd,v,None if ov is None else (ov&~field)|imm))
    # LDRB/STRB unsigned immediate byte offset only; reject signed/indexed forms.
    # A byte load into Wt zeros the remainder of Xt, and a byte store reads low 8 bits.
    if word&0xff800000==0x39000000:
        load=bool(word&(1<<22));disp=(word>>10)&0xfff
        base,_=read(rn,64,'sp');addr=b.binary('add',base,b.const(disp),64)
        if load:
            v=b.value(8);b.ops.append(ir.Load(v,addr));f=write(rd,v)
        else:
            v,_=read(rd,8);b.ops.append(ir.Store(addr,v));f=facts
        return go(f,True)
    # LDRH/STRH unsigned scaled imm12; no signed/indexed/writeback forms.
    if word&0xff800000==0x79000000:
        load=bool(word&(1<<22));disp=((word>>10)&0xfff)*2
        base,_=read(rn,64,'sp');addr=b.binary('add',base,b.const(disp),64)
        if load:
            v=b.value(16);b.ops.append(ir.Load(v,addr));f=write(rd,v)
        else:
            v,_=read(rd,16);b.ops.append(ir.Store(addr,v));f=facts
        return go(f,True)
    if word&0xbf800000==0xb9000000:
        width=64 if word&(1<<30) else 32;load=bool(word&(1<<22));disp=((word>>10)&0xfff)*(width//8)
        base,_=read(rn,64,'sp');addr=b.binary('add',base,b.const(disp),64)
        if load:
            v=b.value(width);b.ops.append(ir.Load(v,addr));f=write(rd,v)
        else:
            v,_=read(rd,width);b.ops.append(ir.Store(addr,v));f=facts
        return go(f,True)
    fail('instruction unsupported')
def lift_arm_image(image):
    if image.machine!=183:raise UnsupportedARM('expected AArch64 ELF image')
    if any(s.vaddr<STACK_TOP and STACK_LO<s.vaddr+s.memsz for s in image.segments):raise UnsupportedARM('ELF overlaps synthetic stack')
    entry=(image.entry,());facts_at={entry:Facts(frozenset({'sp'}))};pending=deque([entry]);queued={entry};words={};blocks={};has_memory=False
    while pending:
        node=pending.popleft();queued.remove(node);pc,ctx=node
        if pc not in words:
            if len(words)>=ir.MAX_BLOCKS:raise UnsupportedARM('instruction limit exceeded')
            words[pc]=decode(image,pc)
        body,edges,needs=lower(words[pc],pc,ctx,facts_at[node]);blocks[node]=body;has_memory|=needs
        for dest,context,f in edges:
            k=(dest,context);old=facts_at.get(k);new=f if old is None else old.join(f)
            if old is None and len(facts_at)>=MAX_CONTEXTS:raise UnsupportedARM('static context limit exceeded')
            if old!=new:
                facts_at[k]=new
                if k not in queued:pending.append(k);queued.add(k)
    if has_memory and sum(s.memsz for s in image.segments if s.flags&(PF_R|PF_W))+STACK_SIZE>4*1024*1024:raise UnsupportedARM('guest image exceeds 4 MiB emitter limit')
    p=ir.Program(tuple(ir.RegDecl(r) for r in REGS),(('sp',STACK_TOP,MASK),),tuple((f,None) for f in ir.FLAGS),image.segments,ir.Stack(STACK_LO,STACK_SIZE) if has_memory else None,ir.Key(image.entry),tuple(blocks[k] for k in sorted(blocks)))
    ir.validate(p);return p
