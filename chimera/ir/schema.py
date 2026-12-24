"""Whole-guest typed block-local SSA. Architectural state is explicit."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Literal
import re
from ..elf import Segment,PF_W,PF_X
Ty=int|Literal['bool']
WIDTHS=(8,16,32,64)
FLAGS=('CF','PF','AF','ZF','SF','OF')
_COMMON=frozenset(('zero','sign','parity'))
ALU_FLAGS={'add':_COMMON|{'carry','overflow','aux'},'sub':_COMMON|{'borrow','overflow','aux'},'and':_COMMON,'or':_COMMON,'xor':_COMMON,'mul':frozenset(),'shl':frozenset(),'lshr':frozenset(),'ashr':frozenset()}
MAX_BLOCKS=100000;MAX_CONTEXT=8;MAX_EFFECTS=256;MAX_MEM=64*1024*1024
U64_MAX=(1<<64)-1
NAME=re.compile(r'[A-Za-z][A-Za-z0-9_]{0,31}\Z')
class InvalidIR(ValueError):pass
def mask(bits):return (1<<bits)-1
def is_bits(ty):return type(ty) is int and ty in WIDTHS
def is_type(ty):return is_bits(ty) or ty=='bool'
@dataclass(frozen=True,slots=True)
class Value:
    id:int
    ty:Ty
@dataclass(frozen=True,slots=True)
class Const:
    value:int|bool
    ty:Ty
Atom=Value|Const
@dataclass(frozen=True,slots=True,order=True)
class Key:
    pc:int
    context:tuple[int,...]=()
@dataclass(frozen=True,slots=True)
class RegDecl:
    name:str
    width:int=64
@dataclass(frozen=True,slots=True)
class ReadReg:
    out:Value
    reg:str
    lsb:int=0
@dataclass(frozen=True,slots=True)
class WriteReg:
    reg:str
    src:Atom
    policy:Literal['replace','merge','zero_extend']='replace'
    lsb:int=0
@dataclass(frozen=True,slots=True)
class ReadFlag:
    out:Value
    name:str
@dataclass(frozen=True,slots=True)
class WriteFlag:
    name:str
    src:Atom|None
@dataclass(frozen=True,slots=True)
class Alu:
    out:Value
    op:str
    lhs:Atom
    rhs:Atom
    flags:tuple[tuple[str,Value],...]=()
@dataclass(frozen=True,slots=True)
class Cast:
    out:Value
    src:Atom
    kind:Literal['trunc','zext','sext']
@dataclass(frozen=True,slots=True)
class BoolNot:
    out:Value
    src:Atom
@dataclass(frozen=True,slots=True)
class Select:
    out:Value
    cond:Atom
    yes:Atom
    no:Atom
@dataclass(frozen=True,slots=True)
class Load:
    out:Value
    addr:Atom
@dataclass(frozen=True,slots=True)
class Store:
    addr:Atom
    src:Atom
@dataclass(frozen=True,slots=True)
class Push64:
    stack_reg:str
    src:Atom
@dataclass(frozen=True,slots=True)
class Pop64:
    out:Value
    stack_reg:str
Effect=ReadReg|WriteReg|ReadFlag|WriteFlag|Alu|Cast|BoolNot|Select|Load|Store|Push64|Pop64
@dataclass(frozen=True,slots=True)
class Goto:
    target:Key
@dataclass(frozen=True,slots=True)
class Branch:
    cond:Atom
    yes:Key
    no:Key
@dataclass(frozen=True,slots=True)
class Call:
    target:Key
    return_pc:int
    stack_reg:str
@dataclass(frozen=True,slots=True)
class Ret:
    target:Key
    expected:int
    stack_reg:str
@dataclass(frozen=True,slots=True)
class LinkCall:
    target:Key
    return_pc:int
    link_reg:str
@dataclass(frozen=True,slots=True)
class LinkRet:
    target:Key
    expected:int
    link_reg:str
@dataclass(frozen=True,slots=True)
class DynamicCall:
    target:Key
    continuation:Key
    stack_reg:str
@dataclass(frozen=True,slots=True)
class DynamicRet:
    allowed:tuple[Key,...]
    stack_reg:str
@dataclass(frozen=True,slots=True)
class Syscall:
    service:Literal['write','read']
    args:tuple[Atom,...]
    result_reg:str
    next:Key
    set_regs:tuple[tuple[str,Const],...]=()
    undef_regs:tuple[str,...]=()
    undef_flags:tuple[str,...]=()
@dataclass(frozen=True,slots=True)
class Exit:
    status:Atom
Term=Goto|Branch|Call|Ret|LinkCall|LinkRet|DynamicCall|DynamicRet|Syscall|Exit
@dataclass(frozen=True,slots=True)
class Block:
    key:Key
    effects:tuple[Effect,...]
    terminator:Term
@dataclass(frozen=True,slots=True)
class Stack:
    base:int
    size:int
    # Tail bytes placed at top-len(initial); all lower stack bytes undefined.
    initial:bytes=b''
    @property
    def top(self):return self.base+self.size
@dataclass(frozen=True,slots=True)
class Program:
    registers:tuple[RegDecl,...]
    initial_regs:tuple[tuple[str,int,int],...]
    initial_flags:tuple[tuple[str,bool|None],...]
    segments:tuple[Segment,...]
    stack:Stack|None
    entry:Key
    blocks:tuple[Block,...]
def validate(p:Program)->None:
    """Structural and block-local SSA validation; not admission of arbitrary guest code."""
    def need(ok,msg):
        if not ok:raise InvalidIR(msg)
    def uint(x,bits=64):return type(x) is int and 0<=x<=mask(bits)
    def key_ok(k):return type(k) is Key and uint(k.pc) and type(k.context) is tuple and len(k.context)<=MAX_CONTEXT and all(uint(x) for x in k.context)
    need(type(p) is Program,'expected Program')
    need(type(p.registers) is tuple and 1<=len(p.registers)<=128,'register declaration bounds')
    regs={}
    for r in p.registers:
        need(type(r) is RegDecl and type(r.name) is str and NAME.fullmatch(r.name) is not None and is_bits(r.width),'bad register declaration')
        need(r.name not in regs,'duplicate register');regs[r.name]=r.width
    need(type(p.initial_regs) is tuple and type(p.initial_flags) is tuple,'initial state tuples')
    seen=set()
    for name,val,defined in p.initial_regs:
        need(name in regs and name not in seen and uint(val,regs[name]) and uint(defined,regs[name]),'invalid initial register state');seen.add(name)
    seen=set()
    for name,val in p.initial_flags:
        need(name in FLAGS and name not in seen and (val is None or type(val) is bool),'invalid initial flag');seen.add(name)
    need(type(p.segments) is tuple,'segments tuple')
    extents=[];total=0
    for s in p.segments:
        need(type(s) is Segment and type(s.data) is bytes and uint(s.vaddr) and type(s.memsz) is int and len(s.data)<=s.memsz and 0<s.memsz<=(1<<64)-s.vaddr,'invalid segment')
        need(not(s.flags&PF_W and s.flags&PF_X),'writable executable mapping unsupported')
        extents.append((s.vaddr,s.vaddr+s.memsz));total+=s.memsz
    if p.stack is not None:
        s=p.stack;need(type(s) is Stack and uint(s.base) and type(s.size) is int and 0<s.size<=U64_MAX-s.base,'invalid stack')
        need(type(s.initial) is bytes and len(s.initial)<=min(s.size,65536),'invalid initialized stack payload')
        extents.append((s.base,s.top));total+=s.size
    extents.sort();need(total<=MAX_MEM and all(a[1]<=b[0] for a,b in zip(extents,extents[1:])),'memory overlap or budget')
    need(type(p.blocks) is tuple and 1<=len(p.blocks)<=MAX_BLOCKS,'block count bounds')
    keys=set()
    for b in p.blocks:
        need(type(b) is Block and key_ok(b.key) and b.key not in keys,'invalid/duplicate block key');keys.add(b.key)
    need(key_ok(p.entry) and p.entry in keys and p.entry.context==(),'invalid entry')
    dynamic=any(type(b.terminator) in (DynamicCall,DynamicRet) for b in p.blocks)
    if dynamic:need(all(b.key.context==() and type(b.terminator) not in (Call,Ret,LinkCall,LinkRet) for b in p.blocks),"mixed dynamic and static call policies")
    for b in p.blocks:
        vals={}
        def atom(a,ty=None):
            need(type(a) in (Value,Const) and is_type(a.ty),'invalid atom')
            if type(a) is Value:need(type(a.id) is int and vals.get(a.id)==a.ty,'undefined or mistyped SSA value')
            else:need((type(a.value) is bool if a.ty=='bool' else uint(a.value,a.ty)),'invalid constant')
            need(ty is None or a.ty==ty,'operand type mismatch');return a.ty
        def define(v,ty=None):
            need(type(v) is Value and type(v.id) is int and 0<=v.id<=65535 and v.id not in vals and is_type(v.ty),'invalid/duplicate SSA result')
            need(ty is None or v.ty==ty,'result type mismatch');vals[v.id]=v.ty
        def reg_slice(reg,lsb,bits):need(reg in regs and is_bits(bits) and type(lsb) is int and 0<=lsb<=regs[reg]-bits,'invalid register slice')
        def stack_reg(reg):need(p.stack is not None and regs.get(reg)==64,'missing stack or invalid stack register')
        def edge(k,context):need(key_ok(k) and k in keys and k.context==context,'invalid control edge/context')
        need(type(b.effects) is tuple and len(b.effects)<=MAX_EFFECTS,'effect count bounds')
        for op in b.effects:
            if type(op) is ReadReg:reg_slice(op.reg,op.lsb,op.out.ty);define(op.out)
            elif type(op) is WriteReg:
                bits=atom(op.src);reg_slice(op.reg,op.lsb,bits)
                need(op.policy in ('replace','merge','zero_extend'),'bad register write policy')
                if op.policy=='replace':need(op.lsb==0 and bits==regs[op.reg],'replace requires full register')
                if op.policy=='zero_extend':need(op.lsb==0,'zero-extension requires low bit')
            elif type(op) is ReadFlag:need(op.name in FLAGS,'unknown flag');define(op.out,'bool')
            elif type(op) is WriteFlag:
                need(op.name in FLAGS,'unknown flag')
                if op.src is not None:atom(op.src,'bool')
            elif type(op) is Alu:
                need(op.op in ALU_FLAGS and is_bits(op.out.ty),'invalid ALU op');need(op.op not in ('shl','lshr','ashr') or op.out.ty in (32,64),'shift width unsupported');atom(op.lhs,op.out.ty);atom(op.rhs,op.out.ty)
                define(op.out);need(type(op.flags) is tuple,'flag tuple');seen=set()
                for name,v in op.flags:
                    need(name in ALU_FLAGS[op.op] and name not in seen,'invalid ALU flag');seen.add(name);define(v,'bool')
            elif type(op) is Cast:
                old=atom(op.src);new=op.out.ty;need(is_bits(old) and is_bits(new),'invalid cast type')
                need((op.kind=='trunc' and new<old) or (op.kind in ('zext','sext') and new>old),'invalid cast direction');define(op.out)
            elif type(op) is BoolNot:atom(op.src,'bool');define(op.out,'bool')
            elif type(op) is Select:atom(op.cond,'bool');atom(op.yes,op.out.ty);atom(op.no,op.out.ty);define(op.out)
            elif type(op) is Load:atom(op.addr,64);need(is_bits(op.out.ty),'invalid load width');define(op.out)
            elif type(op) is Store:atom(op.addr,64);need(is_bits(atom(op.src)),'invalid store width')
            elif type(op) is Push64:stack_reg(op.stack_reg);atom(op.src,64)
            elif type(op) is Pop64:stack_reg(op.stack_reg);define(op.out,64)
            else:raise InvalidIR('unknown effect')
        t=b.terminator;ctx=b.key.context
        if type(t) is Goto:edge(t.target,ctx)
        elif type(t) is Branch:atom(t.cond,'bool');edge(t.yes,ctx);edge(t.no,ctx)
        elif type(t) is Call:stack_reg(t.stack_reg);need(uint(t.return_pc) and len(ctx)<MAX_CONTEXT,'invalid call return/depth');edge(t.target,ctx+(t.return_pc,))
        elif type(t) is Ret:stack_reg(t.stack_reg);need(bool(ctx) and t.expected==ctx[-1] and t.target.pc==t.expected,'invalid return continuation');edge(t.target,ctx[:-1])
        elif type(t) is LinkCall:need(regs.get(t.link_reg)==64 and uint(t.return_pc) and len(ctx)<MAX_CONTEXT,'invalid link call');edge(t.target,ctx+(t.return_pc,))
        elif type(t) is LinkRet:need(regs.get(t.link_reg)==64 and bool(ctx) and t.expected==ctx[-1] and t.target.pc==t.expected,'invalid link return');edge(t.target,ctx[:-1])
        elif type(t) is DynamicCall:
            stack_reg(t.stack_reg);edge(t.target,());edge(t.continuation,())
        elif type(t) is DynamicRet:
            stack_reg(t.stack_reg);need(type(t.allowed) is tuple and 1<=len(t.allowed)<=MAX_BLOCKS and len(set(t.allowed))==len(t.allowed),'invalid dynamic return sites')
            for target in t.allowed:edge(target,())
        elif type(t) is Syscall:
            need(t.service in ('write','read') and type(t.args) is tuple and len(t.args)==3 and regs.get(t.result_reg)==64,'unsupported syscall')
            for a in t.args:atom(a,64)
            edge(t.next,ctx);seen={t.result_reg}
            need(type(t.set_regs) is tuple and type(t.undef_regs) is tuple and type(t.undef_flags) is tuple,'bad syscall effects')
            for name,c in t.set_regs:
                need(name in regs and name not in seen and type(c) is Const,'conflicting syscall register write');atom(c,regs[name]);seen.add(name)
            for name in t.undef_regs:need(name in regs and name not in seen,'conflicting syscall clobber');seen.add(name)
            need(all(f in FLAGS for f in t.undef_flags) and len(set(t.undef_flags))==len(t.undef_flags),'invalid flag clobber')
        elif type(t) is Exit:atom(t.status,64)
        else:raise InvalidIR('unknown terminator')
