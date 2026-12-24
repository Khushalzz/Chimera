"""x86-64 ELF admission and lifting into typed guest IR."""
from collections import deque
from dataclasses import dataclass
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from .elf import load_elf, PF_R, PF_W
from .memory import STACK_TOP, STACK_SIZE
from .ir import schema as ir

STACK_LO = STACK_TOP - STACK_SIZE
MAX_CALL_DEPTH = 8
MAX_CONTEXTS = 100000

MASK = (1 << 64) - 1
REGS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp', *(f'r{i}' for i in range(8,16)))
R32 = ('eax','ebx','ecx','edx','esi','edi','ebp','esp', *(f'r{i}d' for i in range(8,16)))
REGMAP = {**{r:(r,64) for r in REGS}, **{r:(a,32) for r,a in zip(R32,REGS)}}

class Unsupported(ValueError):
    pass

@dataclass(frozen=True)
class Facts:
    defined: frozenset[str] = frozenset()
    zf: bool = False
    rax: int | None = None
    def join(self, other):
        return Facts(self.defined & other.defined, self.zf and other.zf,
                     self.rax if self.rax == other.rax else None)
    def put(self, dst, constant=None, zf=None):
        return Facts(self.defined | {dst}, self.zf if zf is None else zf,
                     constant if dst == 'rax' else self.rax)


def u64(value):
    return f'UINT64_C(0x{value & MASK:016x})'


def label(pc, returns=()):
    return f'L_{pc:x}' + ''.join(f'_r{r:x}' for r in returns)


def decode(image, cap, pc):
    try:
        raw = image.read_exec(pc, 15)
        insn = next(cap.disasm(raw, pc, count=1), None)
    except (ValueError, TypeError) as exc:
        raise Unsupported(f'0x{pc:x}: instruction outside executable bytes') from exc
    if insn is None or insn.address != pc:
        raise Unsupported(f'0x{pc:x}: cannot decode instruction')
    if any(insn.prefix):
        raise Unsupported(f'0x{pc:x}: legacy instruction prefix unsupported')
    return insn


class Builder:
    def __init__(self):self.ops=[];self.counter=0
    def value(self,w):
        v=ir.Value(self.counter,w);self.counter+=1;return v
    def const(self,v,w=64):return ir.Const(v&ir.mask(w),w)
    def read(self,r,w=64):
        out=self.value(w);self.ops.append(ir.ReadReg(out,r));return out
    def write(self,r,v):
        self.ops.append(ir.WriteReg(r,v,'replace' if v.ty==64 else 'zero_extend'))
    def binary(self,m,a,b,w,flags=False):
        out=self.value(w);effects=()
        if flags:
            names=['zero','sign','parity']
            if m in ('add','sub'):names+=['carry' if m=='add' else 'borrow','overflow','aux']
            effects=tuple((n,self.value('bool')) for n in names)
        self.ops.append(ir.Alu(out,m,a,b,effects))
        if flags:
            values=dict(effects)
            for flag,name in (('ZF','zero'),('SF','sign'),('PF','parity'),('CF','carry' if m=='add' else 'borrow'),('OF','overflow'),('AF','aux')):
                src=values.get(name)
                if flag in ('CF','OF') and src is None:src=ir.Const(False,'bool')
                self.ops.append(ir.WriteFlag(flag,src))
        return out
    def trunc(self,v,w):
        if w==v.ty:return v
        out=self.value(w);self.ops.append(ir.Cast(out,v,'trunc'));return out

def lower(ins,facts,returns=()):
    """Decode one admitted instruction into typed effects and a terminator."""
    b=Builder();ops,mn=ins.operands,ins.mnemonic;nxt=(ins.address+ins.size)&MASK
    key=ir.Key(ins.address,returns)
    def err(s):raise Unsupported(f'0x{ins.address:x} {mn} {ins.op_str}: {s}')
    def check(n):
        if len(ops)!=n:err(f'expected {n} operands')
    def reg(op):
        if op.type!=X86_OP_REG:err('expected register')
        name=ins.reg_name(op.reg)
        if name not in REGMAP:err(f'unsupported register {name}')
        canonical,width=REGMAP[name]
        if op.size*8!=width:err('register width mismatch')
        return canonical,width
    def read(op,w):
        if op.type==X86_OP_IMM:
            val=op.imm&ir.mask(w);return b.const(val,w),val
        if op.type!=X86_OP_REG:err('memory operands unsupported')
        r,rw=reg(op)
        if rw!=w:err('mixed register widths')
        if r not in facts.defined:err(f'read of unmodeled or undefined guest register {r}')
        val=facts.rax if r=='rax' else None
        if val is not None:val&=ir.mask(w)
        return b.read(r,w),val
    def addr(op):
        if op.type!=X86_OP_MEM:err('expected memory operand')
        m=op.mem
        if m.segment or m.scale not in (1,2,4,8):err('unsupported address mode')
        out=b.const(m.disp)
        if m.base==X86_REG_RIP:out=b.binary('add',out,b.const(nxt),64)
        elif m.base:
            r=ins.reg_name(m.base)
            if r not in REGS or r not in facts.defined:err('undefined or unsupported address base')
            out=b.binary('add',out,b.read(r),64)
        if m.index:
            r=ins.reg_name(m.index)
            if r not in REGS or r not in facts.defined:err('undefined or unsupported address index')
            out=b.binary('add',out,b.binary('mul',b.read(r),b.const(m.scale),64),64)
        return out
    def target(op):
        if op.type!=X86_OP_IMM:err('indirect control flow unsupported')
        return op.imm&MASK
    def block(term,edges,needs=False):return ir.Block(key,tuple(b.ops),term),edges,needs
    def go(pc,f,needs=False):return block(ir.Goto(ir.Key(pc,returns)),[(pc,returns,f)],needs)
    if mn=='push':
        check(1)
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        op=ops[0]
        if op.type==X86_OP_IMM:
            size=ins.imm_size
            if size not in (1,4):err('unsupported push immediate')
            value=b.const(int.from_bytes(ins.bytes[ins.imm_offset:ins.imm_offset+size],'little',signed=True))
        else:value,_=read(op,64)
        b.ops.append(ir.Push64('rsp',value));return go(nxt,facts,True)
    if mn=='pop':
        check(1)
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        dst,w=reg(ops[0])
        if w!=64:err('only 64-bit pop supported')
        out=b.value(64);b.ops.append(ir.Pop64(out,'rsp'));b.write(dst,out);return go(nxt,facts.put(dst),True)
    if mn in ('mov','movabs'):
        check(2)
        if ops[0].type==X86_OP_MEM:
            w=ops[0].size*8
            if w not in (8,16,32,64):err('unsupported store width')
            value,_=read(ops[1],w);b.ops.append(ir.Store(addr(ops[0]),value));return go(nxt,facts,True)
        dst,w=reg(ops[0])
        if ops[1].type==X86_OP_MEM:
            if ops[1].size*8!=w:err('memory load width mismatch')
            address=addr(ops[1]);out=b.value(w);b.ops.append(ir.Load(out,address));b.write(dst,out)
            return go(nxt,facts.put(dst),True)
        value,const=read(ops[1],w);b.write(dst,value);return go(nxt,facts.put(dst,const))
    if mn=='lea':
        check(2);dst,w=reg(ops[0])
        value=b.trunc(addr(ops[1]),w);m=ops[1].mem
        const=(nxt+m.disp)&ir.mask(w) if m.base==X86_REG_RIP and not m.index else None
        b.write(dst,value);return go(nxt,facts.put(dst,const))
    if mn in ('xor','add','sub','cmp','test','and','or'):
        check(2);dst,w=reg(ops[0])
        if mn=='xor' and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
            value=b.binary('xor',b.const(0,w),b.const(0,w),w,True);b.write(dst,value)
            return go(nxt,facts.put(dst,0,True))
        a,av=read(ops[0],w);c,cv=read(ops[1],w)
        if mn in ('cmp','test'):
            b.binary('sub' if mn=='cmp' else 'and',a,c,w,True)
            return go(nxt,Facts(facts.defined,True,facts.rax))
        val=None
        if av is not None and cv is not None:
            val={'xor':lambda:av^cv,'add':lambda:av+cv,'sub':lambda:av-cv,'and':lambda:av&cv,'or':lambda:av|cv}[mn]()&ir.mask(w)
        b.write(dst,b.binary(mn,a,c,w,True));return go(nxt,facts.put(dst,val,True))
    if mn=='nop':check(0);return go(nxt,facts)
    if mn=='call':
        check(1);dest=target(ops[0])
        if bytes(ins.bytes[:1])!=b'\xe8' or ins.size!=5:err('only near rel32 call supported')
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        if len(returns)>=MAX_CALL_DEPTH:err('static call depth exceeds limit (recursive calls unsupported)')
        context=returns+(nxt,)
        return block(ir.Call(ir.Key(dest,context),nxt,'rsp'),[(dest,context,facts)],True)
    if mn=='ret':
        check(0)
        if bytes(ins.bytes)!=b'\xc3':err('only plain near return supported')
        if not returns:err('return without a statically approved continuation')
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        dest,context=returns[-1],returns[:-1]
        return block(ir.Ret(ir.Key(dest,context),dest,'rsp'),[(dest,context,facts)],True)
    if mn=='jmp':check(1);return go(target(ops[0]),facts)
    if mn in ('je','jz','jne','jnz'):
        check(1)
        if not facts.zf:err('branch reads undefined/unmodeled ZF')
        dest=target(ops[0]);v=b.value('bool');b.ops.append(ir.ReadFlag(v,'ZF'))
        if mn in ('jne','jnz'):
            inv=b.value('bool');b.ops.append(ir.BoolNot(inv,v));v=inv
        return block(ir.Branch(v,ir.Key(dest,returns),ir.Key(nxt,returns)),[(dest,returns,facts),(nxt,returns,facts)])
    if mn=='syscall':
        check(0)
        if 'rax' not in facts.defined or facts.rax not in (1,60):err('only statically resolved Linux x86-64 syscall write(1)/exit(60) supported')
        if 'rdi' not in facts.defined:err('undefined syscall argument RDI')
        if facts.rax==60:return block(ir.Exit(b.read('rdi')),[])
        if not {'rsi','rdx'}<=facts.defined:err('undefined syscall write argument RSI/RDX')
        after=Facts((facts.defined|{'rax','rcx'})-{'r11'},False,None)
        args=(b.read('rdi'),b.read('rsi'),b.read('rdx'))
        return block(ir.Syscall('write',args,'rax',ir.Key(nxt,returns),(('rcx',b.const(nxt)),),('r11',),ir.FLAGS),[(nxt,returns,after)],True)
    err('instruction unsupported')

def lift_x86_image(image):
    cap=Cs(CS_ARCH_X86,CS_MODE_64);cap.detail=True
    if any(s.vaddr<STACK_TOP and STACK_LO<s.vaddr+s.memsz for s in image.segments):raise Unsupported('ELF overlaps synthetic stack')
    entry=(image.entry,());facts_at={entry:Facts(frozenset({'rsp'}))};pending=deque([entry]);queued={entry}
    insns,owners,bodies={},{},{};has_memory=False
    while pending:
        node=pending.popleft();queued.remove(node);pc,returns=node
        if pc not in insns:
            if len(insns)>=100000:raise Unsupported('instruction limit exceeded')
            ins=decode(image,cap,pc)
            for a in range(pc,pc+ins.size):
                if a in owners and owners[a]!=pc:raise Unsupported(f'0x{pc:x}: overlapping instruction decode')
                owners[a]=pc
            insns[pc]=ins
        body,edges,needs=lower(insns[pc],facts_at[node],returns);bodies[node]=body;has_memory|=needs
        for dest,context,f in edges:
            k=(dest,context);old=facts_at.get(k);new=f if old is None else old.join(f)
            if old is None and len(facts_at)>=MAX_CONTEXTS:raise Unsupported('static context limit exceeded')
            if old!=new:
                facts_at[k]=new
                if k not in queued:pending.append(k);queued.add(k)
    # Preserve prior emitter's 4 MiB active-memory limit exactly.
    if has_memory and sum(s.memsz for s in image.segments if s.flags&(PF_R|PF_W))+STACK_SIZE>4*1024*1024:raise Unsupported('guest image exceeds 4 MiB emitter limit')
    program=ir.Program(tuple(ir.RegDecl(r) for r in REGS),(('rsp',STACK_TOP,MASK),),tuple((f,None) for f in ir.FLAGS),image.segments,ir.Stack(STACK_LO,STACK_SIZE) if has_memory else None,ir.Key(image.entry),tuple(bodies[k] for k in sorted(bodies)))
    ir.validate(program);return program
