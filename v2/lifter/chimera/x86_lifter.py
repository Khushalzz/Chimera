"""x86-64 ELF admission and lifting into typed guest IR."""
from collections import deque
from heapq import heappush, heappop
from dataclasses import dataclass,replace
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_FS
from .elf import load_elf, PF_R, PF_W, PF_X, Segment
from .memory import STACK_TOP, STACK_SIZE, VIRTUAL_ARENA_LO, VIRTUAL_ARENA_SIZE
from .ir import schema as ir

STACK_LO = STACK_TOP - STACK_SIZE
MAX_CALL_DEPTH = ir.MAX_CONTEXT
MAX_CONTEXTS = ir.MAX_BLOCKS
MAX_TRANSFERS = MAX_CONTEXTS * 8
MAX_STACK_FACTS = 64
MAX_CANDIDATES = 16
MAX_TABLE_SLOTS = 256  # A byte-indexed switch may repeat the same default target.

MASK = (1 << 64) - 1
REGS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp', *(f'r{i}' for i in range(8,16)))
# Linux v6.12 native ELF exec: elf_common_init plus successful exec return
# in RAX. Not generic SysV or arbitrary function-entry semantics.
LINUX_ENTRY_ZERO = ('rax','rbx','rcx','rdx','rsi','rdi','rbp',*(f'r{i}' for i in range(8,16)))
R32 = ('eax','ebx','ecx','edx','esi','edi','ebp','esp', *(f'r{i}d' for i in range(8,16)))
R16=('ax','bx','cx','dx','si','di','bp','sp',*(f'r{i}w' for i in range(8,16)))
R8=('al','bl','cl','dl','sil','dil','bpl','spl',*(f'r{i}b' for i in range(8,16)))
REGMAP={**{r:(r,64,0) for r in REGS},**{a:(r,32,0) for a,r in zip(R32,REGS)},**{a:(r,16,0) for a,r in zip(R16,REGS)},**{a:(r,8,0) for a,r in zip(R8,REGS)},**{a:(r,8,8) for a,r in zip(('ah','bh','ch','dh'),REGS[:4])}}
XMM=tuple(f'xmm{i}' for i in range(16))
VECTOR_FORMS={'pxor':(0x66,0xef),'xorps':(None,0x57),'pand':(0x66,0xdb),'por':(0x66,0xeb),'movd':(0x66,(0x6e,0x7e)),'movq':(None,0x7e),'pmuludq':(0x66,0xf4),'punpckldq':(0x66,0x62),'pcmpgtd':(0x66,0x66),'pandn':(0x66,0xdf),'punpcklbw':(0x66,0x60),'pshuflw':(0xf2,0x70),'pshufd':(0x66,0x70),'movdqu':(0xf3,(0x6f,0x7f)),'movdqa':(0x66,(0x6f,0x7f)),'movups':(None,(0x10,0x11)),'movaps':(None,(0x28,0x29))}
LOGIC_FLAGS=frozenset(ir.FLAGS)-{'AF'}
ALL_FLAGS=frozenset(ir.FLAGS)
class Unsupported(ValueError):pass
class Unimplemented(Unsupported):
    """Decoded instruction or service without an execution implementation.

    ``kind`` separates unimplemented instructions from unimplemented syscalls so
    trap diagnostics can never confuse either with an ordinary guest HLT.
    """
    def __init__(self,message,*,kind='instruction',pc=None,text=None):
        super().__init__(message)
        self.kind=kind;self.pc=pc;self.text=text if text is not None else message

def call_context(returns,nxt):
    # Continuation tuples partition facts by call path. A repeated active
    # call site denotes recursion, not an acyclic chain needing more depth.
    if nxt in returns:raise Unsupported(f'static call depth: recursive continuation 0x{nxt:x}')
    if len(returns)>=MAX_CALL_DEPTH:raise Unsupported('static call depth exceeds IR context limit')
    return returns+(nxt,)

@dataclass(frozen=True)
class Facts:
    defined:frozenset[str]=frozenset()
    flags:frozenset[str]=frozenset()
    rax:int|None=None
    partial:tuple[tuple[str,int],...]=()
    vectors:frozenset[str]=frozenset()
    constants:tuple[tuple[str,int],...]=()
    track_constants:bool=False
    flag_values:tuple[tuple[str,bool],...]=()
    stack_values:tuple[tuple[int,int],...]=()
    stack_aliases:tuple[tuple[str,int],...]=()
    mmap_results:frozenset[str]=frozenset()
    # Exact process-entry alignment residue; unavailable in legacy profile.
    rsp_mod16:int|None=None
    # Bounded candidate value sets per fully defined register. A set is only
    # retained while every write to the register was a proven constant; joins
    # union two finite sets and drop the register when either side is unknown
    # or the union would exceed MAX_CANDIDATES.
    candidates:tuple[tuple[str,tuple[int,...]],...]=()
    # Historical saved values are NOT current memory/register facts. They are
    # an incomplete, bounded whitelist for guarded dispatch after an uncertain
    # store. Never use them for constant folding, syscall admission or aliases.
    stack_history:tuple[tuple[int,tuple[int,...]],...]=()
    runtime_targets:tuple[tuple[str,tuple[int,...]],...]=()
    def mmap_result(self,name):
        return self.track_constants and name in self.defined and name in self.mmap_results
    def stack_alias(self,name):
        if not self.track_constants or name not in self.defined:return None
        return 0 if name=='rsp' else dict(self.stack_aliases).get(name)
    # Relative to current RSP, not an assumed absolute entry address.
    # Retain only exact qwords, bound to active nonnegative offsets.
    def clear_stack(self):return replace(self,stack_values=())
    def shift_stack(self,delta):
        if not self.track_constants or delta is None or abs(delta)>STACK_SIZE:return replace(self,stack_values=(),stack_history=(),stack_aliases=(),rsp_mod16=None)
        return replace(self,stack_values=tuple((offset-delta,value) for offset,value in self.stack_values if 0<=offset-delta<=STACK_SIZE-8),
                       stack_history=tuple((offset-delta,values) for offset,values in self.stack_history if 0<=offset-delta<=STACK_SIZE-8),
                       stack_aliases=tuple((name,offset-delta) for name,offset in self.stack_aliases if -STACK_SIZE<=offset-delta<=STACK_SIZE),
                       rsp_mod16=None if self.rsp_mod16 is None else (self.rsp_mod16+delta)%16)
    def push_value(self,value):
        state=self.shift_stack(-8)
        if not self.track_constants or value is None:return state
        return replace(state,stack_values=((0,value&MASK),)+state.stack_values[:MAX_STACK_FACTS-1],
                       stack_history=((0,(value&MASK,)),)+state.stack_history[:MAX_STACK_FACTS-1])
    def pop_value(self):
        value=dict(self.stack_values).get(0) if self.track_constants else None
        return value,self.shift_stack(8)
    def store_relative(self,offset,width):
        if offset is None or not -STACK_SIZE<=offset<=STACK_SIZE:return self.clear_stack()
        return replace(self,stack_values=tuple((start,value) for start,value in self.stack_values if start+8<=offset or offset+width<=start),
                       stack_history=tuple((start,values) for start,values in self.stack_history if start+8<=offset or offset+width<=start))
    def flag_value(self,name):
        return dict(self.flag_values).get(name) if self.track_constants and name in self.flags else None
    # RSP remains deliberately untracked because implicit stack operations
    # and process-entry profiles can change it without a scalar write.
    def value(self,r):
        if r not in self.defined:return None
        if r=='rax':return self.rax
        return dict(self.constants).get(r) if self.track_constants and r!='rsp' else None
    def candidate_set(self,name):
        if not self.track_constants or name not in self.defined or name=='rsp':return ()
        return dict(self.candidates).get(name,())
    def runtime_set(self,name):
        return dict(self.runtime_targets).get(name,()) if self.track_constants and name in self.defined else ()
    def hint(self,name,values):
        hints=dict(self.runtime_targets);hints.pop(name,None)
        if self.track_constants and name in self.defined and name!='rsp' and 0<len(values)<=MAX_CANDIDATES:
            hints[name]=tuple(sorted(set(values)))
        return replace(self,runtime_targets=tuple((r,hints[r]) for r in REGS if r in hints))
    def with_vector(self,name):return replace(self,vectors=self.vectors|{name})
    def known(self,r):return MASK if r in self.defined else dict(self.partial).get(r,0)
    def has(self,r,w=64,lsb=0):
        m=ir.mask(w)<<lsb;return (self.known(r)&m)==m
    def with_flags(self,flags,values=()):
        known=frozenset(flags);values=dict(values)
        tracked=tuple((name,values[name]) for name in ir.FLAGS if self.track_constants and name in known and type(values.get(name)) is bool)
        return replace(self,flags=known,flag_values=tracked)
    def join(self,other,*,backedge=False):
        # A backedge can enter a loop body after its definitions. Static
        # definedness is may-defined there; every emitted read still performs
        # the interpreter/backend runtime definedness check. Constants and
        # flags remain must-defined and are never propagated from one side.
        masks={r:(self.known(r)|other.known(r)) if backedge else (self.known(r)&other.known(r)) for r in REGS}
        full=frozenset(r for r,m in masks.items() if m==MASK);partial=tuple((r,m) for r,m in masks.items() if 0<m<MASK)
        track=self.track_constants and other.track_constants
        constants=tuple((r,self.value(r)) for r in REGS if track and r not in ('rax','rsp') and r in self.defined and r in other.defined and self.value(r) is not None and self.value(r)==other.value(r))
        flags=self.flags&other.flags
        values=tuple((name,self.flag_value(name)) for name in ir.FLAGS if track and name in flags and self.flag_value(name) is not None and self.flag_value(name)==other.flag_value(name))
        slots=tuple((offset,value) for offset,value in self.stack_values if track and (offset,value) in other.stack_values)
        aliases=tuple((name,offset) for name,offset in self.stack_aliases if track and name in full and (name,offset) in other.stack_aliases)
        merged=()
        if track:
            mine=dict(self.candidates);theirs=dict(other.candidates);keep=[]
            for r in REGS:
                if r=='rsp' or r not in full:continue
                a=mine.get(r,());c=theirs.get(r,())
                if not a or not c:continue
                union=tuple(sorted(set(a)|set(c)))
                if len(union)<=MAX_CANDIDATES:keep.append((r,union))
            merged=tuple(keep)
        def bounded_union(a,b):
            a,b=dict(a),dict(b);out=[]
            for key in sorted(a.keys()|b.keys()):
                values=tuple(sorted(set(a.get(key,()))|set(b.get(key,()))))
                if 0<len(values)<=MAX_CANDIDATES:out.append((key,values))
            return tuple(out)
        history=bounded_union(self.stack_history,other.stack_history)[:MAX_STACK_FACTS] if track else ()
        hints=bounded_union(bounded_union(self.runtime_targets,self.candidates),
                            bounded_union(other.runtime_targets,other.candidates)) if track else ()
        hints=tuple((r,c) for r,c in hints if r in full and r!='rsp')
        return Facts(full,flags,self.rax if 'rax' in self.defined and 'rax' in other.defined and self.rax==other.rax else None,partial,self.vectors&other.vectors,constants,track,values,slots,aliases,(self.mmap_results&other.mmap_results&full) if track else frozenset(),self.rsp_mod16 if track and 'rsp' in full and self.rsp_mod16==other.rsp_mod16 else None,merged,history,hints)
    def put(self,dst,constant=None,*,w=64,lsb=0,stack_delta=None,stack_alias=None,mmap_result=False):
        old=self.known(dst);field=ir.mask(w)<<lsb;new=MASK if w>=32 else old|field
        full=(self.defined|{dst}) if new==MASK else (self.defined-{dst})
        parts=dict(self.partial);parts.pop(dst,None)
        if 0<new<MASK:parts[dst]=new
        old_value=self.value(dst)
        value=None
        if constant is not None:
            if w>=32:value=constant&ir.mask(w)
            elif old_value is not None:value=(old_value&~field)|((constant&ir.mask(w))<<lsb)
        rax=value if dst=='rax' else self.rax
        constants=dict(self.constants);constants.pop(dst,None)
        if self.track_constants and dst not in ('rax','rsp') and dst in full and value is not None:constants[dst]=value
        aliases=dict(self.stack_aliases);aliases.pop(dst,None)
        if self.track_constants and dst!='rsp' and w==64 and lsb==0 and type(stack_alias) is int and -STACK_SIZE<=stack_alias<=STACK_SIZE:
            aliases[dst]=stack_alias
        mapped=self.mmap_results-{dst}
        if self.track_constants and dst!='rsp' and w==64 and lsb==0 and mmap_result:mapped=mapped|{dst}
        cands=dict(self.candidates);cands.pop(dst,None)
        if self.track_constants and dst!='rsp' and dst in full and lsb==0 and w>=32 and value is not None:
            cands[dst]=(value&MASK,)
        result=Facts(full,self.flags,rax,tuple((r,parts[r]) for r in REGS if r in parts),self.vectors,tuple((r,constants[r]) for r in REGS if r in constants),self.track_constants,self.flag_values,self.stack_values,tuple((r,aliases[r]) for r in REGS if r in aliases),mapped,self.rsp_mod16,tuple((r,cands[r]) for r in REGS if r in cands),self.stack_history,
                     tuple((r,c) for r,c in self.runtime_targets if r!=dst))
        return result.shift_stack(stack_delta if w==64 and lsb==0 else None) if dst=='rsp' else result
    def forget(self,dst):
        return replace(self,defined=self.defined-{dst},rax=None if dst=='rax' else self.rax,
                        partial=tuple((r,m) for r,m in self.partial if r!=dst),
                        constants=tuple((r,v) for r,v in self.constants if r!=dst),
                        stack_values=() if dst=='rsp' else self.stack_values,
                        stack_aliases=() if dst=='rsp' else tuple((r,a) for r,a in self.stack_aliases if r!=dst),
                        mmap_results=self.mmap_results-{dst},
                        rsp_mod16=None if dst=='rsp' else self.rsp_mod16,
                        candidates=tuple((r,c) for r,c in self.candidates if r!=dst),
                        stack_history=() if dst=='rsp' else self.stack_history,
                        runtime_targets=tuple((r,c) for r,c in self.runtime_targets if r!=dst))


def mmap_store_disjoint(width):
    # The explicit virtual mmap ABI returns an arena byte address or one of
    # exactly two unsigned errno values.  Use a conservative inclusive range
    # for success; check every possible complete nonwrapping store interval.
    if width not in (1,2,4,8):return False
    ranges=((VIRTUAL_ARENA_LO,VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE-1),(MASK-21,MASK-21),(MASK-11,MASK-11))
    return all(0<=lo<=hi<=MASK-width+1 and (hi+width<=STACK_LO or lo>=STACK_TOP) for lo,hi in ranges)


def u64(value):
    return f'UINT64_C(0x{value & MASK:016x})'


def label(pc, returns=()):
    return f'L_{pc:x}' + ''.join(f'_r{r:x}' for r in returns)


def vector_encoding(ins):
    """Exact required legacy prefix (or none) and optional non-W REX."""
    form=VECTOR_FORMS.get(ins.mnemonic)
    if form is None:return False
    raw=bytes(ins.bytes)
    if not raw:return False
    if ins.mnemonic=='movq':
        # Capstone has already decoded the ModRM/SIB and displacement.
        if len(raw)<4 or raw[0] not in (0x66,0xf3):return False
        rex=raw[1] if 0x40<=raw[1]<=0x4f else 0
        i=1+bool(rex)
        if len(raw)<i+3 or raw[i]!=0x0f:return False
        if rex&8:return raw[0]==0x66 and raw[i+1] in (0x6e,0x7e)
        return (raw[0],raw[i+1]) in ((0xf3,0x7e),(0x66,0xd6))
    i=0
    if form[0] is not None:
        if raw[0]!=form[0]:return False
        i=1
    if i<len(raw) and 0x40<=raw[i]<=0x47:i+=1
    codes=form[1] if isinstance(form[1],tuple) else (form[1],)
    if len(raw)<i+3 or raw[i]!=0x0f or raw[i+1] not in codes:return False
    mod=raw[i+2]>>6
    if ins.mnemonic=='movd':return True
    if ins.mnemonic in ('movdqu','movdqa','movups','movaps'):
        opcode=raw[i+1]
        if ins.mnemonic in ('movdqu','movdqa'):return mod!=3 or opcode==0x6f
        if ins.mnemonic=='movups':return mod!=3 or opcode==0x10
        return mod!=3 or opcode==0x28
    if ins.mnemonic in ('pand','por'):return len(raw)>=i+3
    if mod!=3:return False
    return len(raw)==i+3+(ins.mnemonic in ('pshuflw','pshufd'))

def fs_load_disp(ins):
    """Exact FS absolute disp32 load; no host FS, base, index, or wrap."""
    if ins.mnemonic!='mov' or len(ins.operands)!=2:return None
    dst,src=ins.operands
    if dst.type!=X86_OP_REG or src.type!=X86_OP_MEM or dst.size!=src.size or src.size not in (1,2,4,8):return None
    m=src.mem
    if m.segment!=X86_REG_FS or m.base or m.index or m.scale!=1:return None
    raw=bytes(ins.bytes)
    if not raw or raw[0]!=0x64:return None
    i=1
    if i<len(raw) and raw[i]==0x66:i+=1
    # No index/base extends for the absolute SIB form. REX.R/W allowed.
    if i<len(raw) and raw[i] in (0x40,0x44,0x48,0x4c):i+=1
    if len(raw)!=i+7 or raw[i]!=(0x8a if src.size==1 else 0x8b) or raw[i+1]&0xc7!=0x04 or raw[i+2]!=0x25:return None
    return int.from_bytes(raw[i+3:i+7],'little',signed=True)

def fs_store_disp(ins):
    """Exact FS absolute disp32 store; no host FS or address arithmetic."""
    if ins.mnemonic!='mov' or len(ins.operands)!=2:return None
    dst,src=ins.operands
    if dst.type!=X86_OP_MEM or src.type!=X86_OP_REG or dst.size!=src.size or dst.size not in (1,2,4,8):return None
    m=dst.mem
    if m.segment!=X86_REG_FS or m.base or m.index or m.scale!=1:return None
    raw=bytes(ins.bytes)
    if not raw or raw[0]!=0x64:return None
    i=1
    if i<len(raw) and raw[i]==0x66:i+=1
    if i<len(raw) and raw[i] in (0x40,0x44,0x48,0x4c):i+=1
    if len(raw)!=i+7 or raw[i]!=(0x88 if dst.size==1 else 0x89) or raw[i+1]&0xc7!=0x04 or raw[i+2]!=0x25:return None
    return int.from_bytes(raw[i+3:i+7],'little',signed=True)


def decode(image, cap, pc,*,allow_vector=False,allow_linux_runtime=False):
    try:
        raw = image.read_exec(pc, 15)
        insn = next(cap.disasm(raw, pc, count=1), None)
    except (ValueError, TypeError) as exc:
        raise Unsupported(f'0x{pc:x}: instruction outside executable bytes') from exc
    if insn is None or insn.address != pc:
        raise Unsupported(f'0x{pc:x}: cannot decode instruction')
    if insn.mnemonic == 'endbr64':
        # CET indirect-branch-tracking landing pad. When IBT is not enforced it
        # reads and writes no architectural state; the guest contract models a
        # non-enforcing host, so the exact encoding is admitted as a no-op.
        if bytes(insn.bytes) == b'\xf3\x0f\x1e\xfa':
            return insn
        raise Unsupported(f'0x{pc:x}: unsupported endbr encoding')
    if fs_load_disp(insn) is not None or fs_store_disp(insn) is not None:
        if allow_linux_runtime:return insn
        raise Unsupported(f'0x{pc:x}: virtual FS access disabled')
    if insn.mnemonic in VECTOR_FORMS:
        if allow_vector and vector_encoding(insn):return insn
        raise Unsupported(f'0x{pc:x}: unsupported or disabled vector encoding')
    prefixes=[x for x in insn.prefix if x]
    # Exact Intel multi-byte no-op padding: 66 90 or 0F 1F /0 with only 66/CS prefixes.
    nop_padding=(insn.mnemonic=='nop' and all(x in (0x66,0x2e) for x in prefixes) and (bytes(insn.bytes)==b'\x66\x90' or (tuple(insn.opcode[:2])==(0x0f,0x1f) and ((insn.modrm>>3)&7)==0)))
    locked_rmw=(allow_linux_runtime and insn.mnemonic in ('cmpxchg','lock cmpxchg','xadd','lock xadd') and len(insn.operands)==2
                and insn.operands[0].type==X86_OP_MEM and all(x in (0xf0,0x66) for x in prefixes))
    if prefixes and not nop_padding and not locked_rmw and (prefixes!=[0x66] or not (insn.mnemonic in ('mov','lea','movzx','movsx','add','sub','adc','sbb','div','idiv','and','or','xor','cmp','test','not','neg','inc','dec','imul','shl','sal','shr','sar') or insn.mnemonic.startswith('cmov'))):
        raise Unsupported(f'0x{pc:x}: legacy instruction prefix unsupported')
    return insn


class Builder:
    def __init__(self):self.ops=[];self.counter=0;self.vcounter=0
    def vector(self):
        v=ir.VValue(self.vcounter);self.vcounter+=1;return v
    def vread(self,r):
        v=self.vector();self.ops.append(ir.VReadReg(v,r));return v
    def vwrite(self,r,v):self.ops.append(ir.VWriteReg(r,v))
    def value(self,w):
        v=ir.Value(self.counter,w);self.counter+=1;return v
    def const(self,v,w=64):return ir.Const(v&ir.mask(w),w)
    def read(self,r,w=64,lsb=0):
        out=self.value(w);self.ops.append(ir.ReadReg(out,r,lsb));return out
    def write(self,r,v,lsb=0):
        self.ops.append(ir.WriteReg(r,v,'replace' if v.ty==64 else 'zero_extend' if v.ty==32 else 'merge',lsb))
    def cast(self,v,w,kind):
        if v.ty==w:return v
        out=self.value(w);self.ops.append(ir.Cast(out,v,kind));return out
    def select(self,cond,yes,no):
        v=self.value(yes.ty);self.ops.append(ir.Select(v,cond,yes,no));return v
    def boolnot(self,v):
        out=self.value('bool');self.ops.append(ir.BoolNot(out,v));return out
    def binary(self,m,a,b,w,flags=False,*,preserve_cf=False):
        out=self.value(w);effects=()
        if flags:
            names=['zero','sign','parity']
            if m in ('add','sub'):
                if not preserve_cf:names+=['carry' if m=='add' else 'borrow']
                names+=['overflow','aux']
            effects=tuple((n,self.value('bool')) for n in names)
        self.ops.append(ir.Alu(out,m,a,b,effects))
        if flags:
            values=dict(effects)
            for flag,name in (('ZF','zero'),('SF','sign'),('PF','parity'),('CF','carry' if m=='add' else 'borrow'),('OF','overflow'),('AF','aux')):
                if flag=='CF' and preserve_cf:continue
                src=values.get(name)
                if flag in ('CF','OF') and src is None:src=ir.Const(False,'bool')
                self.ops.append(ir.WriteFlag(flag,src))
        return out
    def trunc(self,v,w):
        if w==v.ty:return v
        out=self.value(w);self.ops.append(ir.Cast(out,v,'trunc'));return out

def popcount64(b,x):
    """Branch-free 64-bit popcount over the admitted ALU subset (no loops)."""
    v=b.binary('sub',x,b.binary('and',b.binary('lshr',x,b.const(1,64),64),b.const(0x5555555555555555,64),64),64)
    v=b.binary('add',b.binary('and',v,b.const(0x3333333333333333,64),64),
               b.binary('and',b.binary('lshr',v,b.const(2,64),64),b.const(0x3333333333333333,64),64),64)
    v=b.binary('and',b.binary('add',v,b.binary('lshr',v,b.const(4,64),64),64),b.const(0x0F0F0F0F0F0F0F0F,64),64)
    return b.binary('lshr',b.binary('mul',v,b.const(0x0101010101010101,64),64),b.const(56,64),64)


def lower(ins,facts,returns=(),*,allow_read=False,allow_vector=False,allow_linux_runtime=False,synth=None):
    """Decode one admitted instruction into typed effects and a terminator."""
    b=Builder();ops,mn=ins.operands,ins.mnemonic.removeprefix('lock ');nxt=(ins.address+ins.size)&MASK
    key=ir.Key(ins.address,returns)
    def err(s):raise Unsupported(f'0x{ins.address:x} {mn} {ins.op_str}: {s}')
    def check(n):
        if len(ops)!=n:err(f'expected {n} operands')
    def reg(op):
        if op.type!=X86_OP_REG:err('expected register')
        info=REGMAP.get(ins.reg_name(op.reg))
        if info is None or op.size*8!=info[1]:err('unsupported register or width')
        return info
    def read(op,w):
        if op.type==X86_OP_IMM:
            size,off=ins.imm_size,ins.imm_offset
            if size not in (1,2,4,8) or size*8>w or not 0<=off<=ins.size-size:err('unsupported immediate encoding')
            val=int.from_bytes(ins.bytes[off:off+size],'little',signed=True)&ir.mask(w)
            return b.const(val,w),val
        if op.type==X86_OP_MEM:
            if op.size*8!=w:err('memory width mismatch')
            address=addr(op);v=b.value(w);b.ops.append(ir.Load(v,address))
            # Reuse only an existing push-proven exact qword. The emitted
            # checked load is retained; arbitrary stores never create facts.
            known=None
            if allow_linux_runtime and facts.track_constants and w==64 and not op.mem.index:
                offset=relative_address(op)
                if offset is not None:
                    known=dict(facts.stack_values).get(offset)
            return v,known
        r,rw,lsb=reg(op)
        if rw!=w:err('mixed register widths')
        if not facts.has(r,w,lsb):err(f'read of unmodeled or undefined guest register {r}')
        val=facts.value(r)
        if val is not None:val=(val>>lsb)&ir.mask(w)
        return b.read(r,w,lsb),val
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
    def signed64(value):return ((value+(1<<63))&MASK)-(1<<63)
    def equal(a,c,w):
        out=b.value('bool');b.ops.append(ir.Alu(b.value(w),'xor',a,c,(('zero',out),)))
        return out
    def parity(v,w):
        out=b.value('bool');b.ops.append(ir.Alu(b.value(w),'or',v,b.const(0,w),(('parity',out),)))
        return out
    def boolxor(a,c):return b.select(a,b.boolnot(c),c)
    def relative_address(op):
        if op.type!=X86_OP_MEM:return None
        m=op.mem
        if not m.base or m.segment:return None
        name=ins.reg_name(m.base);base=facts.stack_alias(name)
        if base is None:return None
        # Existing exact RSP-relative indexed form may keep a bounded known
        # index. Derived aliases deliberately require no index at all.
        if name!='rsp' and m.index and facts.rsp_mod16 is None:return None
        index=facts.value(ins.reg_name(m.index)) if m.index else 0
        if index is None:return None
        offset=base+m.disp+signed64(index)*m.scale
        return offset if -STACK_SIZE<=offset<=STACK_SIZE else None
    def absolute_address(op):
        if op.type!=X86_OP_MEM:return None
        m=op.mem
        if m.segment:return None
        base=nxt if m.base==X86_REG_RIP else facts.value(ins.reg_name(m.base)) if m.base else 0
        index=facts.value(ins.reg_name(m.index)) if m.index else 0
        return (base+index*m.scale+m.disp)&MASK if base is not None and index is not None else None
    def disjoint_stack(address,width):
        return address is not None and width is not None and 0<=address<=MASK and 0<=width<=MASK-address+1 and (width==0 or address+width<=STACK_LO or address>=STACK_TOP)
    def after_store(op,width):
        rel=relative_address(op)
        if rel is not None:return facts.store_relative(rel,width)
        if disjoint_stack(absolute_address(op),width):return facts
        m=op.mem
        if m.base and not m.segment and not m.index and not m.disp and facts.mmap_result(ins.reg_name(m.base)) and mmap_store_disjoint(width):return facts
        return facts.clear_stack()
    def target(op,indirect_kind=None):
        if op.type==X86_OP_IMM:return op.imm&MASK
        if not allow_linux_runtime or indirect_kind not in ('call','jmp') or op.type!=X86_OP_REG:
            err('indirect control flow unsupported')
        name,width,lsb=reg(op);raw=bytes(ins.bytes);i=0
        if raw and raw[0] in (0x40,0x41,0x48,0x49):i+=1
        extension=2 if indirect_kind=='call' else 4
        if width!=64 or lsb or len(raw)!=i+2 or raw[i]!=0xff or raw[i+1]>>6!=3 or (raw[i+1]>>3)&7!=extension:
            err('unsupported singleton indirect encoding')
        dest=facts.value(name)
        if dest is None:err('indirect target not statically singleton-proven')
        value,_=read(op,64);b.ops.append(ir.CheckTarget(value,dest))
        return dest
    def block(term,edges,needs=False):
        needs=needs or any(type(op) in (ir.Load,ir.FSLoad,ir.Store,ir.Push64,ir.Pop64,ir.VLoad,ir.VStore) for op in b.ops)
        return ir.Block(key,tuple(b.ops),term),edges,needs
    def condition(suffix):
        aliases={'z':'e','nz':'ne','c':'b','nae':'b','nb':'ae','nc':'ae','na':'be','nbe':'a','nge':'l','nl':'ge','ng':'le','nle':'g','pe':'p','po':'np'}
        s=aliases.get(suffix,suffix)
        def flag(name):
            if name not in facts.flags:err(f'condition reads undefined/unmodeled {name}')
            v=b.value('bool');b.ops.append(ir.ReadFlag(v,name));return v
        def inv(v):return b.boolnot(v)
        def bor(a,c):return b.select(a,ir.Const(True,'bool'),c)
        def bxor(a,c):return b.select(a,inv(c),c)
        if s in ('e','ne'):v=flag('ZF');return inv(v) if s=='ne' else v
        if s in ('b','ae'):v=flag('CF');return inv(v) if s=='ae' else v
        if s in ('be','a'):v=bor(flag('CF'),flag('ZF'));return inv(v) if s=='a' else v
        if s in ('s','ns'):v=flag('SF');return inv(v) if s=='ns' else v
        if s in ('o','no'):v=flag('OF');return inv(v) if s=='no' else v
        if s in ('p','np'):v=flag('PF');return inv(v) if s=='np' else v
        if s in ('l','ge','le','g'):
            v=bxor(flag('SF'),flag('OF'))
            if s in ('le','g'):v=bor(v,flag('ZF'))
            return inv(v) if s in ('ge','g') else v
        err('unsupported condition code')
    def known_condition(v):
        # Evaluate only the exact condition SSA already emitted by condition().
        # No branch predictor or guessed flag meaning; unknown stays unknown.
        if not allow_linux_runtime:return None
        values={}
        def value(a):
            return a.value if type(a) is ir.Const else values.get(a.id)
        for op in b.ops:
            if type(op) is ir.ReadFlag:values[op.out.id]=facts.flag_value(op.name)
            elif type(op) is ir.BoolNot:
                x=value(op.src);values[op.out.id]=None if x is None else not x
            elif type(op) is ir.Select:
                cond=value(op.cond);yes,no=value(op.yes),value(op.no)
                values[op.out.id]=(yes if cond else no) if cond is not None else yes if yes==no else None
        result=value(v)
        return result if type(result) is bool else None
    def go(pc,f,needs=False):return block(ir.Goto(ir.Key(pc,returns)),[(pc,returns,f)],needs)
    fsdisp=fs_load_disp(ins)
    fsstore=fs_store_disp(ins)
    if fsstore is not None:
        if not allow_linux_runtime:err('virtual FS store disabled')
        source,_=read(ops[1],ops[1].size*8)
        b.ops.append(ir.FSStore(fsstore,source))
        return go(nxt,facts,True)
    if fsdisp is not None:
        if not allow_linux_runtime:err('virtual FS load disabled')
        dst,w,lsb=reg(ops[0])
        out=b.value(w);b.ops.append(ir.FSLoad(out,fsdisp));b.write(dst,out,lsb)
        return go(nxt,facts.put(dst,w=w,lsb=lsb),True)
    if mn in VECTOR_FORMS:
        if not allow_vector or not vector_encoding(ins):err('unsupported or disabled vector encoding')
        def xmm(op):
            if op.type!=X86_OP_REG or op.size!=16:err('expected 128-bit XMM register')
            name=ins.reg_name(op.reg)
            if name not in XMM:err('unsupported XMM register')
            return name
        def vr(op):
            name=xmm(op)
            if name not in facts.vectors:err(f'read of undefined guest vector {name}')
            return b.vread(name)
        if mn in ('movd','movq'):
            check(2);w=32 if mn=='movd' else 64
            dst_op,src_op=ops
            if dst_op.type==X86_OP_MEM:
                if dst_op.size*8!=w:err('invalid scalar vector store width')
                v=vr(src_op)
                b.ops.append((ir.VStoreD if w==32 else ir.VStoreQ)(addr(dst_op),v))
                return go(nxt,after_store(dst_op,w//8),True)
            if dst_op.size!=16:
                if not allow_linux_runtime:err('scalar vector extraction requires Linux runtime')
                dst,dw,dl=reg(dst_op)
                if dw!=w:err('invalid scalar vector destination width')
                out=b.value(w);b.ops.append(ir.VExtractD(out,vr(src_op)));b.write(dst,out,dl)
                return go(nxt,facts.put(dst,w=w,lsb=dl))
            dst=xmm(dst_op);v=b.vector()
            if w==64 and src_op.type==X86_OP_MEM:
                if src_op.size!=8:err('MOVQ requires qword memory')
                b.ops.append(ir.VLoadQ(v,addr(src_op)));b.vwrite(dst,v)
                return go(nxt,facts.with_vector(dst),True)
            if not allow_linux_runtime and (w==64 or src_op.type!=X86_OP_REG):
                err('extended scalar vector move requires Linux runtime')
            if src_op.size==16:
                scalar=b.value(w);b.ops.append(ir.VExtractD(scalar,vr(src_op)))
            else:scalar,_=read(src_op,w)
            b.ops.append(ir.VMovD(v,scalar))
        elif mn in ('pmuludq','punpckldq','pcmpgtd','pandn'):
            check(2);dst=xmm(ops[0]);a=vr(ops[0]);c=vr(ops[1]);v=b.vector()
            cls={'pmuludq':ir.VMulUDQ,'punpckldq':ir.VUnpackLo32,'pcmpgtd':ir.VCmpGt32,'pandn':ir.VPandN}[mn]
            b.ops.append(cls(v,a,c))
        elif mn in ('pxor','xorps'):
            check(2);dst=xmm(ops[0]);src=xmm(ops[1])
            if dst==src:
                # Exact legacy register-only zero idiom has no input dependence.
                v=b.vector();b.ops.append(ir.VConst(v,bytes(16)))
            else:
                a,c=vr(ops[0]),vr(ops[1]);v=b.vector()
                b.ops.append(ir.VXor(v,a,c))
        elif mn in ('pand','por'):
            check(2);dst=xmm(ops[0]);a=vr(ops[0])
            if ops[1].type==X86_OP_MEM:
                if ops[1].size!=16:err('vector logic requires 16-byte memory operand')
                c=b.vector();b.ops.append(ir.VLoad(c,addr(ops[1]),1))
            else:c=vr(ops[1])
            v=b.vector();b.ops.append((ir.VAnd if mn=='pand' else ir.VOr)(v,a,c))
        elif mn=='punpcklbw':
            check(2);dst=xmm(ops[0]);a,c=vr(ops[0]),vr(ops[1]);v=b.vector()
            b.ops.append(ir.VUnpackLo8(v,a,c))
        elif mn in ('pshuflw','pshufd'):
            check(3);dst=xmm(ops[0]);src=vr(ops[1])
            if ops[2].type!=X86_OP_IMM or ins.imm_size!=1 or ins.imm_offset!=ins.size-1:
                err('vector shuffle requires encoded imm8')
            imm=int(ins.bytes[-1]);v=b.vector()
            b.ops.append((ir.VShuffleLo16 if mn=='pshuflw' else ir.VShuffle32)(v,src,imm))
        else:
            check(2);alignment=16 if mn in ('movdqa','movaps') else 1
            if ops[0].type==X86_OP_MEM:
                if ops[0].size!=16:err('vector move requires 16-byte memory operand')
                v=vr(ops[1]);b.ops.append(ir.VStore(addr(ops[0]),v,alignment))
                return go(nxt,after_store(ops[0],16),True)
            dst=xmm(ops[0])
            if ops[1].type==X86_OP_REG:
                if not allow_linux_runtime:err('vector register copy requires Linux runtime profile')
                source=vr(ops[1]);b.vwrite(dst,source);return go(nxt,facts.with_vector(dst))
            if ops[1].type!=X86_OP_MEM or ops[1].size!=16:err('vector move requires 16-byte memory operand')
            v=b.vector();b.ops.append(ir.VLoad(v,addr(ops[1]),alignment))
        b.vwrite(dst,v);return go(nxt,facts.with_vector(dst))
    if mn=='hlt':
        check(0)
        if not allow_linux_runtime or bytes(ins.bytes)!=b'\xf4':err('unsupported or disabled guest HLT trap')
        return block(ir.GuestTrap(),[])
    if mn=='push':
        check(1)
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        op=ops[0]
        if op.type==X86_OP_IMM:
            size=ins.imm_size
            if size not in (1,4):err('unsupported push immediate')
            known=int.from_bytes(ins.bytes[ins.imm_offset:ins.imm_offset+size],'little',signed=True)&MASK
            value=b.const(known)
        else:
            if op.type!=X86_OP_REG:err('unsupported push operand')
            value,known=read(op,64)
        b.ops.append(ir.Push64('rsp',value));return go(nxt,facts.push_value(known),True)
    if mn=='pop':
        check(1)
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        dst,w,lsb=reg(ops[0])
        if w!=64 or lsb:err('only 64-bit pop supported')
        out=b.value(64);b.ops.append(ir.Pop64(out,'rsp'));b.write(dst,out)
        hints=dict(facts.stack_history).get(0,())
        known,after=facts.pop_value();after=after.put(dst,known)
        if known is None:after=after.hint(dst,hints)
        return go(nxt,after,True)
    if mn in ('mov','movabs'):
        check(2)
        if ops[0].type==X86_OP_MEM:
            w=ops[0].size*8
            if w not in (8,16,32,64) or ops[1].type==X86_OP_MEM:err('unsupported store')
            v,_=read(ops[1],w);b.ops.append(ir.Store(addr(ops[0]),v));return go(nxt,after_store(ops[0],w//8),True)
        dst,w,lsb=reg(ops[0]);v,k=read(ops[1],w);b.write(dst,v,lsb)
        alias=facts.stack_alias(ins.reg_name(ops[1].reg)) if w==64 and ops[1].type==X86_OP_REG else None
        mapped=w==64 and ops[1].type==X86_OP_REG and facts.mmap_result(ins.reg_name(ops[1].reg))
        after=facts.put(dst,k,w=w,lsb=lsb,stack_alias=alias,mmap_result=mapped)
        # A full-width copy preserves the complete finite set, not merely a
        # singleton. Partial writes intentionally discard these target facts.
        if w==64 and not lsb and dst!='rsp' and ops[1].type==X86_OP_REG:
            source=REGMAP.get(ins.reg_name(ops[1].reg))
            values=facts.candidate_set(source[0]) if source else ()
            if values:
                cands=dict(after.candidates);cands[dst]=values
                after=replace(after,candidates=tuple((r,cands[r]) for r in REGS if r in cands))
            if source:after=after.hint(dst,facts.runtime_set(source[0]))
        if w==64 and not lsb and synth is not None and allow_linux_runtime and ops[1].type==X86_OP_MEM:
            m=ops[1].mem
            if not m.segment and m.scale==1 and m.base and m.base!=X86_REG_RIP:
                after=after.hint(dst,synth.field_candidates(m.disp))
        return go(nxt,after)
    if mn in ('movzx','movsx','movsxd'):
        check(2);dst,w,lsb=reg(ops[0]);sw=ops[1].size*8
        if sw not in (8,16,32) or sw>=w or ops[1].type not in (X86_OP_REG,X86_OP_MEM):err('unsupported extension')
        if mn=='movsxd' and (sw,w)!=(32,64):err('unsupported movsxd width')
        if mn=='movzx' and sw==32:err('unsupported movzx width')
        a,k=read(ops[1],sw);kind='zext' if mn=='movzx' else 'sext'
        if k is not None and kind=='sext' and k&(1<<(sw-1)):k-=1<<sw
        b.write(dst,b.cast(a,w,kind),lsb);return go(nxt,facts.put(dst,k,w=w,lsb=lsb))
    if mn=='lea':
        check(2);dst,w,lsb=reg(ops[0]);v=b.trunc(addr(ops[1]),w);m=ops[1].mem
        k=(nxt+m.disp)&ir.mask(w) if m.base==X86_REG_RIP and not m.index else None
        if allow_linux_runtime:
            base=nxt if m.base==X86_REG_RIP else facts.value(ins.reg_name(m.base)) if m.base else 0
            index=facts.value(ins.reg_name(m.index)) if m.index else 0
            if base is not None and index is not None:k=(base+index*m.scale+m.disp)&ir.mask(w)
        delta=relative_address(ops[1]) if dst=='rsp' and w==64 and m.base and ins.reg_name(m.base)=='rsp' else None
        alias=relative_address(ops[1]) if dst!='rsp' and w==64 and (not m.index or facts.rsp_mod16 is not None) else None
        b.write(dst,v,lsb);return go(nxt,facts.put(dst,k,w=w,lsb=lsb,stack_delta=delta,stack_alias=alias))
    if mn in ('adc','sbb'):
        check(2);w=ops[0].size*8
        if w not in (8,16,32,64):err('unsupported carry arithmetic width')
        carry=condition('b')
        a,av=read(ops[0],w);c,cv=read(ops[1],w)
        op,cf=('add','carry') if mn=='adc' else ('sub','borrow')
        # Two modular operations. Carry/borrow and nibble carry cannot
        # occur twice. Signed overflow may occur twice, cancelling out.
        def step(x,y,names):
            value=b.value(w);flags={name:b.value('bool') for name in names}
            b.ops.append(ir.Alu(value,op,x,y,tuple(flags.items())))
            return value,flags
        mid,first=step(a,c,(cf,'aux','overflow'))
        result,last=step(mid,b.select(carry,b.const(1,w),b.const(0,w)),
                         (cf,'aux','overflow','zero','sign','parity'))
        if ops[0].type==X86_OP_MEM:
            b.ops.append(ir.Store(addr(ops[0]),result));after=after_store(ops[0],w//8)
        else:
            dst,_,lsb=reg(ops[0]);b.write(dst,result,lsb)
            cin=facts.flag_value('CF');known=None
            if None not in (av,cv,cin):known=av+(cv+cin if mn=='adc' else -cv-cin)
            after=facts.put(dst,known,w=w,lsb=lsb)
        for name,keyname in (('CF',cf),('AF','aux'),('OF','overflow')):
            b.ops.append(ir.WriteFlag(name,boolxor(first[keyname],last[keyname])))
        for name,keyname in (('ZF','zero'),('SF','sign'),('PF','parity')):
            b.ops.append(ir.WriteFlag(name,last[keyname]))
        return go(nxt,after.with_flags(ALL_FLAGS))
    if mn in ('xor','add','sub','cmp','test','and','or'):
        check(2);w=ops[0].size*8
        if w not in (8,16,32,64):err('unsupported integer width')
        fs=ALL_FLAGS if mn in ('add','sub','cmp') else LOGIC_FLAGS
        if mn in ('cmp','test'):
            a,av=read(ops[0],w);c,cv=read(ops[1],w);op='sub' if mn=='cmp' else 'and'
            b.binary(op,a,c,w,True);known=()
            if allow_linux_runtime and av is not None and cv is not None:
                from .ir.reference import alu_flags
                _,computed=alu_flags(op,w,av,cv)
                aliases={'ZF':'zero','SF':'sign','PF':'parity','CF':'borrow','OF':'overflow','AF':'aux'}
                known=tuple((flag,computed.get(name,False)) for flag,name in aliases.items() if flag in fs)
            return go(nxt,facts.with_flags(fs,known))
        if ops[0].type==X86_OP_MEM:
            # Ordinary non-LOCK read/modify/write, encountered by real PE
            # byte transforms. Retain both checked accesses and invalidate
            # overlapping saved-stack facts for the complete write interval.
            a,_=read(ops[0],w);c,_=read(ops[1],w)
            value=b.binary(mn,a,c,w,True)
            b.ops.append(ir.Store(addr(ops[0]),value))
            return go(nxt,after_store(ops[0],w//8).with_flags(fs),True)
        dst,w,lsb=reg(ops[0])
        if mn=='xor' and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
            v=b.binary(mn,b.const(0,w),b.const(0,w),w,True);b.write(dst,v,lsb)
            return go(nxt,facts.put(dst,0,w=w,lsb=lsb).with_flags(fs))
        a,av=read(ops[0],w);c,cv=read(ops[1],w);v=None
        if av is not None and cv is not None:v={'xor':lambda:av^cv,'add':lambda:av+cv,'sub':lambda:av-cv,'and':lambda:av&cv,'or':lambda:av|cv}[mn]()&ir.mask(w)
        delta=signed64(cv if mn=='add' else -cv) if dst=='rsp' and w==64 and cv is not None and mn in ('add','sub') else None
        alias=None
        # Only precise aligned process-entry facts: modulo-u64 arithmetic
        # on two exact relative pointers cancels the common unknown RSP.
        if allow_linux_runtime and facts.rsp_mod16 is not None and w==64 and lsb==0:
            lhs=facts.stack_alias(dst)
            rhs=facts.stack_alias(ins.reg_name(ops[1].reg)) if ops[1].type==X86_OP_REG else None
            if lhs is not None:
                if mn=='sub' and rhs is not None and dst!='rsp':v=(lhs-rhs)&MASK
                elif mn in ('add','sub') and cv is not None and dst!='rsp':alias=lhs+signed64(cv if mn=='add' else -cv)
                elif mn=='and' and cv==(MASK^15):
                    aligned=lhs-((facts.rsp_mod16+lhs)%16)
                    if dst=='rsp':delta=aligned
                    else:alias=aligned
        b.write(dst,b.binary(mn,a,c,w,True),lsb);return go(nxt,facts.put(dst,v,w=w,lsb=lsb,stack_delta=delta,stack_alias=alias).with_flags(fs))
    if mn in ('inc','dec'):
        check(1);dst,w,lsb=reg(ops[0])
        # Register-only FE /0,/1 (8-bit) or FF /0,/1 (16/32/64-bit).
        # Match the legacy opcode bytes and ModRM, not a mnemonic alone.
        raw=bytes(ins.bytes);i=0
        if raw and raw[0]==0x66:i+=1
        if i<len(raw) and 0x40<=raw[i]<=0x4f:i+=1
        if len(raw)!=i+2 or raw[i]!=(0xfe if w==8 else 0xff) or raw[i+1]>>6!=3 or (raw[i+1]>>3)&7!=(0 if mn=='inc' else 1):
            err('unsupported INC/DEC register encoding')
        a,k=read(ops[0],w);m='add' if mn=='inc' else 'sub'
        b.write(dst,b.binary(m,a,b.const(1,w),w,True,preserve_cf=True),lsb)
        if k is not None:k=(k+(1 if mn=='inc' else -1))&ir.mask(w)
        flags=(ALL_FLAGS-{'CF'})|(facts.flags&{'CF'})
        return go(nxt,facts.put(dst,k,w=w,lsb=lsb).with_flags(flags,(('CF',facts.flag_value('CF')),)))
    if mn in ('not','neg'):
        check(1);dst,w,lsb=reg(ops[0]);a,k=read(ops[0],w)
        v=b.binary('xor',a,b.const(ir.mask(w),w),w) if mn=='not' else b.binary('sub',b.const(0,w),a,w,True)
        k=None if k is None else (~k if mn=='not' else -k)&ir.mask(w)
        b.write(dst,v,lsb);f=facts.put(dst,k,w=w,lsb=lsb)
        return go(nxt,f if mn=='not' else f.with_flags(ALL_FLAGS))
    if mn=='bt':
        check(2)
        if ops[0].type!=X86_OP_REG or ops[1].type not in (X86_OP_REG,X86_OP_IMM):err('only register BT supported')
        _,w,_=reg(ops[0])
        if w not in (32,64):err('unsupported BT width')
        source,known=read(ops[0],w)
        index,bit=read(ops[1],w)
        if bit is not None:bit&=w-1
        extracted=b.binary('and',b.binary('lshr',source,index,w),b.const(1,w),w)
        zero=b.value('bool');b.ops.append(ir.Alu(b.value(w),'or',extracted,b.const(0,w),(('zero',zero),)))
        b.ops.append(ir.WriteFlag('CF',b.boolnot(zero)))
        for flag in ('OF','SF','AF','PF'):b.ops.append(ir.WriteFlag(flag,None))
        flags=(facts.flags&{'ZF'})|{'CF'}
        values=(('CF',bool((known>>bit)&1)),) if known is not None and bit is not None else ()
        if facts.flag_value('ZF') is not None:values+=(('ZF',facts.flag_value('ZF')),)
        return go(nxt,facts.with_flags(flags,values))
    if mn=='xadd':
        check(2)
        if not allow_linux_runtime or ops[0].type!=X86_OP_MEM or ops[1].type!=X86_OP_REG:err('XADD requires explicit single-thread Linux memory runtime')
        w=ops[0].size*8
        if w not in (8,16,32,64):err('unsupported XADD width')
        raw=bytes(ins.bytes);i=0;prefix=[]
        while i<len(raw) and raw[i] in (0xf0,0x66):prefix.append(raw[i]);i+=1
        if len(prefix)!=len(set(prefix)) or 0xf0 not in prefix:err('XADD requires LOCK prefix')
        if i<len(raw) and 0x40<=raw[i]<=0x4f:i+=1
        if raw[i:i+2]!=bytes((0x0f,0xc0 if w==8 else 0xc1)) or len(raw)<=i+2:err('unsupported XADD encoding')
        old,_=read(ops[0],w);source,_=read(ops[1],w)
        value=b.binary('add',old,source,w,True)
        b.ops.append(ir.Store(addr(ops[0]),value))
        dst,dw,lsb=reg(ops[1]);b.write(dst,old,lsb)
        return go(nxt,after_store(ops[0],w//8).put(dst,w=dw,lsb=lsb).with_flags(ALL_FLAGS),True)
    if mn=='cmpxchg':
        # LOCK is meaningful only within the admitted single-thread, private
        # guest-memory contract. No shared/threaded Win32/Linux execution is
        # admitted; the checked RMW stays within one indivisible IR block.
        check(2)
        if not allow_linux_runtime or ops[0].type!=X86_OP_MEM:err('CMPXCHG requires explicit single-thread Linux runtime')
        w=ops[0].size*8
        if w not in (8,16,32,64):err('unsupported CMPXCHG width')
        raw=bytes(ins.bytes);i=0;prefix=[]
        while i<len(raw) and raw[i] in (0xf0,0x66):prefix.append(raw[i]);i+=1
        if len(prefix)!=len(set(prefix)):err('duplicate CMPXCHG prefix')
        if i<len(raw) and 0x40<=raw[i]<=0x4f:i+=1
        if raw[i:i+2]!=bytes((0x0f,0xb0 if w==8 else 0xb1)) or len(raw)<=i+2 or raw[i+2]>>6==3:
            err('unsupported CMPXCHG encoding')
        old,old_known=read(ops[0],w);source,_=read(ops[1],w)
        if not facts.has('rax',w):err('undefined CMPXCHG accumulator')
        accumulator=b.read('rax',w)
        b.binary('sub',accumulator,old,w,True)
        equal=next(op.src for op in reversed(b.ops) if type(op) is ir.WriteFlag and op.name=='ZF')
        b.ops.append(ir.Store(addr(ops[0]),b.select(equal,source,old)))
        if w==32:
            if not facts.has('rax',64):err('unmodeled upper CMPXCHG accumulator')
            value=b.select(equal,b.read('rax'),b.cast(old,64,'zext'));b.write('rax',value)
        else:b.write('rax',b.select(equal,accumulator,old))
        return go(nxt,after_store(ops[0],w//8).put('rax',w=64 if w==32 else w).with_flags(ALL_FLAGS),True)
    if mn=='xchg':
        check(2);w=ops[0].size*8
        if w not in (8,16,32,64) or ops[0].size!=ops[1].size:err('unsupported XCHG width')
        raw=bytes(ins.bytes);i=0
        if raw and raw[0]==0x66:i+=1
        if i<len(raw) and 0x40<=raw[i]<=0x4f:i+=1
        if len(raw)<i+2 or not (raw[i] in (0x86,0x87) or (w==64 and 0x90<=raw[i]<=0x97)):err('unsupported XCHG encoding')
        if ops[0].type==X86_OP_MEM:
            old,_=read(ops[0],w);source,_=read(ops[1],w)
            b.ops.append(ir.Store(addr(ops[0]),source))
            dst,dw,lsb=reg(ops[1]);b.write(dst,old,lsb)
            return go(nxt,after_store(ops[0],w//8).put(dst,w=dw,lsb=lsb),True)
        if ops[0].type!=X86_OP_REG or ops[1].type!=X86_OP_REG:err('unsupported XCHG operands')
        a,_=read(ops[0],w);c,_=read(ops[1],w)
        da,dw,dl=reg(ops[0]);ca,cw,cl=reg(ops[1])
        b.write(da,c,dl);b.write(ca,a,cl)
        return go(nxt,facts.put(da,w=dw,lsb=dl).put(ca,w=cw,lsb=cl))
    if mn in ('div','idiv'):
        check(1)
        if not allow_linux_runtime or ops[0].type not in (X86_OP_REG,X86_OP_MEM):err('DIV requires explicit single-thread Linux runtime')
        w=ops[0].size*8
        if w not in (16,32,64):err('unsupported DIV width')
        raw=bytes(ins.bytes);i=0
        if raw and raw[0]==0x66:i+=1
        if i<len(raw) and 0x40<=raw[i]<=0x4f:i+=1
        group=6 if mn=='div' else 7
        if len(raw)<i+2 or raw[i]!=0xf7 or (raw[i+1]>>3)&7!=group:err('unsupported DIV encoding')
        source,_=read(ops[0],w)
        if not facts.has('rax',w) or not facts.has('rdx',w):err('undefined DIV dividend')
        low,high=b.read('rax',w),b.read('rdx',w)
        # Both results use the original operands. Commit only after all traps.
        quotient,remainder=b.value(w),b.value(w)
        b.ops.append(ir.Div(quotient,low,high,source,mn=='idiv',False))
        b.ops.append(ir.Div(remainder,low,high,source,mn=='idiv',True))
        b.write('rax',quotient);b.write('rdx',remainder)
        for flag in ir.FLAGS:b.ops.append(ir.WriteFlag(flag,None))
        return go(nxt,facts.put('rax',w=w).put('rdx',w=w).with_flags(()))
    if mn=='mul':
        check(1);w=ops[0].size*8
        if not allow_linux_runtime or w not in (32,64):err('unsupported MUL width/profile')
        if not facts.has('rax',w):err('undefined MUL accumulator')
        lhs=b.read('rax',w);rhs,_=read(ops[0],w)
        low=b.binary('mul',lhs,rhs,w);high=b.value(w)
        b.ops.append(ir.MulHigh(high,lhs,rhs))
        overflow=b.boolnot(equal(high,b.const(0,w),w))
        b.write('rax',low);b.write('rdx',high)
        for flag in ir.FLAGS:b.ops.append(ir.WriteFlag(flag,overflow if flag in ('CF','OF') else None))
        return go(nxt,facts.put('rax',w=w).put('rdx',w=w).with_flags(('CF','OF')))
    if mn=='imul':
        if len(ops) not in (2,3):err('one-operand double-width IMUL unsupported')
        dst,w,lsb=reg(ops[0]);a,av=read(ops[0] if len(ops)==2 else ops[1],w);c,cv=read(ops[-1],w)
        v=b.binary('mul',a,c,w);b.write(dst,v,lsb);k=None if av is None or cv is None else (av*cv)&ir.mask(w)
        for flag in ir.FLAGS:b.ops.append(ir.WriteFlag(flag,None))
        return go(nxt,facts.put(dst,k,w=w,lsb=lsb).with_flags(()))
    if mn in ('shl','sal','shr','sar'):
        check(2);dst,w,lsb=reg(ops[0]);a,k=read(ops[0],w)
        if w not in (32,64):err('only 32/64-bit shifts supported')
        if ops[1].type==X86_OP_REG:
            if not allow_linux_runtime or ins.reg_name(ops[1].reg)!='cl':err('unsupported variable shift count')
            raw,count=read(ops[1],8)
            masked=b.binary('and',b.cast(raw,w,'zext'),b.const(w-1,w),w)
        elif ops[1].type==X86_OP_IMM:
            count=ops[1].imm;masked=b.const(count&(w-1),w)
        else:err('unsupported shift count')
        if count is not None:
            count&=w-1
            if count==0:
                b.write(dst,a,lsb)
                return go(nxt,facts.put(dst,k,w=w,lsb=lsb))
        op={'shl':'shl','sal':'shl','shr':'lshr','sar':'ashr'}[mn]
        value=b.binary(op,a,masked,w)
        distance=b.binary('sub',b.const(w,w),masked,w) if op=='shl' else b.binary('sub',masked,b.const(1,w),w)
        def bit(v,i):
            low=b.binary('and',b.binary('lshr',v,i,w),b.const(1,w),w)
            return equal(low,b.const(1,w),w)
        sign=bit(value,b.const(w-1,w));carry=bit(a,distance)
        overflow=(boolxor(sign,carry) if op=='shl' else
                  bit(a,b.const(w-1,w)) if op=='lshr' else ir.Const(False,'bool'))
        for name,v in (('CF',carry),('SF',sign),('PF',parity(value,w)),
                       ('ZF',equal(value,b.const(0,w),w)),('AF',None)):
            b.ops.append(ir.WriteFlag(name,v))
        flags={'CF','SF','PF','ZF'}
        if count is None:
            # lower_multi guards this block with a nonzero count test.
            if synth is None:err('variable shift requires a control-flow guard')
            b.ops.append(ir.WriteFlagSelect('OF',equal(masked,b.const(1,w),w),overflow,None))
            flags&=facts.flags
        else:
            b.ops.append(ir.WriteFlag('OF',overflow if count==1 else None))
            if count==1:flags.add('OF')
        if count is None:k=None
        elif k is not None:
            if op=='ashr' and k&(1<<(w-1)):k-=1<<w
            k=((k<<count) if op=='shl' else (k>>count))&ir.mask(w)
        b.write(dst,value,lsb)
        return go(nxt,facts.put(dst,k,w=w,lsb=lsb).with_flags(flags))
    if mn.startswith('set'):
        check(1);cond=condition(mn[3:]);v=b.select(cond,b.const(1,8),b.const(0,8))
        if ops[0].type==X86_OP_MEM:
            if ops[0].size!=1:err('SETcc byte destination required')
            b.ops.append(ir.Store(addr(ops[0]),v));return go(nxt,after_store(ops[0],1),True)
        dst,w,lsb=reg(ops[0])
        if w!=8:err('SETcc byte destination required')
        b.write(dst,v,lsb);return go(nxt,facts.put(dst,w=w,lsb=lsb))
    if mn.startswith('cmov'):
        check(2);dst,w,lsb=reg(ops[0])
        if w not in (16,32,64):err('unsupported CMOV width')
        src,sc=read(ops[1],w);old,oc=read(ops[0],w);cond=condition(mn[4:])
        b.write(dst,b.select(cond,src,old),lsb);return go(nxt,facts.put(dst,sc if sc==oc else None,w=w,lsb=lsb))
    if mn=='nop':
        if len(ops)!=0 and not (tuple(ins.opcode[:2])==(0x0f,0x1f) and ((ins.modrm>>3)&7)==0):err('unsupported NOP encoding')
        return go(nxt,facts)
    if mn=='call':
        check(1);dest=target(ops[0],'call')
        if ops[0].type==X86_OP_IMM and (bytes(ins.bytes[:1])!=b'\xe8' or ins.size!=5):err('only near rel32 call supported')
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        context=call_context(returns,nxt)
        return block(ir.Call(ir.Key(dest,context),nxt,'rsp'),[(dest,context,facts.push_value(nxt))],True)
    if mn=='ret':
        check(0)
        if bytes(ins.bytes)!=b'\xc3':err('only plain near return supported')
        if not returns:err('return without a statically approved continuation')
        if 'rsp' not in facts.defined:err('undefined guest RSP')
        dest,context=returns[-1],returns[:-1]
        return block(ir.Ret(ir.Key(dest,context),dest,'rsp'),[(dest,context,facts.shift_stack(8))],True)
    if mn=='jmp':check(1);return go(target(ops[0],'jmp'),facts)
    if mn.startswith('j') and mn!='jmp':
        check(1);dest=target(ops[0]);v=condition(mn[1:])
        resolved=known_condition(v)
        if resolved is not None:
            chosen=dest if resolved else nxt
            actual=b.select(v,b.const(dest),b.const(nxt))
            b.ops.append(ir.CheckTarget(actual,chosen))
            return go(chosen,facts)
        return block(ir.Branch(v,ir.Key(dest,returns),ir.Key(nxt,returns)),[(dest,returns,facts),(nxt,returns,facts)])
    if mn=='syscall':
        check(0)
        # Names only label diagnostics; admission is unchanged.
        syscall_names={0:'read',1:'write',2:'open',3:'close',4:'stat',5:'fstat',6:'lstat',8:'lseek',9:'mmap',10:'mprotect',11:'munmap',12:'brk',16:'ioctl',33:'dup2',60:'exit',78:'getdents64',89:'readlink',158:'arch_prctl',218:'set_tid_address',231:'exit_group',257:'openat',262:'newfstatat',291:'statx',302:'prlimit64',318:'getrandom',435:'clone3'}
        services={1:('write',('rdi','rsi','rdx')),60:('exit',('rdi',))}
        if allow_read:services[0]=('read',('rdi','rsi','rdx'))
        if allow_linux_runtime:
            if bytes(ins.bytes)!=b'\x0f\x05':err('unsupported Linux syscall encoding')
            services.update({9:('mmap_anon',('rdi','rsi','rdx','r10','r8','r9')),
                             158:('arch_prctl',('rdi','rsi')),218:('set_tid_address',('rdi',)),
                             7:('poll_stdio',('rdi','rsi','rdx')),2:('open_denied',('rdi','rsi','rdx')),
                             16:('ioctl_nontty',('rdi','rsi','rdx')),20:('writev_stdio',('rdi','rsi','rdx')),
                             202:('futex_wait_private',('rdi','rsi','rdx')),
                             11:('munmap',('rdi','rsi')),
                             204:('sched_getaffinity',('rdi','rsi','rdx')),
                             231:('exit',('rdi',))})
        if allow_linux_runtime and facts.rax is not None and facts.rax not in services:
            number=facts.rax;name=syscall_names.get(number)
            raise Unimplemented(f'0x{ins.address:x} syscall {number}: service unsupported',kind='service',pc=ins.address,
                                text=f'syscall {number} ({name})' if name else f'syscall {number}')
        if 'rax' not in facts.defined or facts.rax not in services:
            err('only statically resolved Linux x86-64 permitted syscalls supported' if allow_read or allow_linux_runtime else 'only statically resolved Linux x86-64 syscall write(1)/exit(60) supported')
        service,regs=services[facts.rax]
        if 'rdi' not in facts.defined:err('undefined syscall argument RDI')
        if service=='exit':return block(ir.Exit(b.read('rdi')),[])
        if not set(regs)<=facts.defined:
            if service in ('read','write'):err('undefined syscall argument RSI/RDX' if allow_read else 'undefined syscall write argument RSI/RDX')
            err(f'undefined syscall argument for {service}: '+','.join(r.upper() for r in regs if r not in facts.defined))
        after=facts.put('rax',mmap_result=allow_linux_runtime and service=='mmap_anon').put('rcx',nxt).forget('r11').with_flags(())
        # Services with a potential guest-memory write may alias saved stack
        # values. mmap_anon is confined to the schema-disjoint virtual arena;
        # write/writev/open_denied/ioctl_nontty/set_tid_address never write guest memory.
        if service=='sched_getaffinity' and not disjoint_stack(facts.value('rdx'),8):after=after.clear_stack()
        if service=='read' and not disjoint_stack(facts.value('rsi'),facts.value('rdx')):after=after.clear_stack()
        if service=='arch_prctl' and facts.value('rdi')!=0x1002 and not disjoint_stack(facts.value('rsi'),8):after=after.clear_stack()
        if service=='poll_stdio' and not disjoint_stack(facts.value('rdi'),24):after=after.clear_stack()
        args=tuple(b.read(r) for r in regs)
        return block(ir.Syscall(service,args,'rax',ir.Key(nxt,returns),(('rcx',b.const(nxt)),),('r11',),ir.FLAGS),[(nxt,returns,after)],True)
    if mn=='endbr64':
        check(0)
        if bytes(ins.bytes)!=b'\xf3\x0f\x1e\xfa':err('unsupported endbr encoding')
        # CET landing pad: no architectural state read or written.
        return go(nxt,facts)
    if mn in ('bsr','bsf'):
        check(2);dst,w,lsb=reg(ops[0])
        if w not in (32,64) or lsb:err('unsupported BSR/BSF destination')
        src,sv=read(ops[1],w);old,ov=read(ops[0],w)
        # x86: when the source is zero the destination is left unchanged and
        # only ZF is defined. Modeled exactly with Select, so no conditional
        # definedness is required.
        is_zero=b.value('bool');tmp=b.value(w)
        b.ops.append(ir.Alu(tmp,'or',src,b.const(0,w),(('zero',is_zero),)))
        x=b.cast(src,64,'zext')
        if mn=='bsr':
            for shift in (1,2,4,8,16,32):
                x=b.binary('or',x,b.binary('lshr',x,b.const(shift,64),64),64)
            index=b.binary('sub',popcount64(b,x),b.const(1,64),64)
        else:
            neg=b.binary('sub',b.const(0,64),x,64)
            lowest=b.binary('and',x,neg,64)
            index=popcount64(b,b.binary('sub',lowest,b.const(1,64),64))
        b.write(dst,b.select(is_zero,old,b.trunc(index,w)),lsb)
        b.ops.append(ir.WriteFlag('ZF',is_zero))
        for flag in ('CF','PF','AF','SF','OF'):b.ops.append(ir.WriteFlag(flag,None))
        known=None
        if sv is not None:
            known=(ov if sv==0 else (sv.bit_length()-1 if mn=='bsr' else (sv&-sv).bit_length()-1))&ir.mask(w)
        return go(nxt,facts.put(dst,known,w=w,lsb=lsb).with_flags(('ZF',),(('ZF',sv==0),) if sv is not None else ()))
    raise Unimplemented(f'0x{ins.address:x} {mn} {ins.op_str}: instruction unsupported',
                        kind='instruction',pc=ins.address,text=' '.join((mn,ins.op_str)).rstrip())

SYNTH_PC_BASE=0x0000_0000_7E00_0000
SYNTH_PC_LIMIT=SYNTH_PC_BASE+0x0010_0000
MSG_SEG_BASE=0x0000_0000_7D00_0000
MSG_SEG_SIZE=0x1000
DISPATCH_FAULT_MESSAGE=b'CHIMERA: guest indirect target mismatch\n'


class Synth:
    """Deterministic allocator for synthetic dispatch blocks and fault data."""

    def __init__(self,image,cap,*,allow_vector=False,allow_linux_runtime=False):
        self.image=image
        self.cap=cap
        self.allow_vector=allow_vector
        self.allow_linux_runtime=allow_linux_runtime
        self.segments=tuple(image.segments)
        self._next=SYNTH_PC_BASE
        self.msg_addr=None
        self._field_cache={}

    def next(self):
        pc=self._next;self._next+=1
        if self._next>=SYNTH_PC_LIMIT:raise Unsupported('synthetic dispatch block limit exceeded')
        return pc

    def field_candidates(self,disp):
        """Bounded executable-pointer hypotheses for a data-object field.

        Initial object pointers are only hints. Every resulting indirect edge
        still compares the loaded runtime value before entering a target.
        """
        if disp in self._field_cache:return self._field_cache[disp]
        bases=set()
        for seg in self.segments:
            for off in range(0,max(0,len(seg.data)-7),8):
                value=int.from_bytes(seg.data[off:off+8],'little')
                if any(s.flags&PF_W and s.vaddr<=value<s.vaddr+s.memsz for s in self.segments):bases.add(value)
        out=set()
        for base in bases:
            data,flags=_image_bytes(self.segments,(base+disp)&MASK,8)
            if data is None:continue
            value=int.from_bytes(data,'little')
            if _is_exec_target(self.segments,value):out.add(value)
            if len(out)>MAX_CANDIDATES:out=set();break
        result=tuple(sorted(out));self._field_cache[disp]=result
        return result

    def message(self):
        """Allocate a read-only guest segment holding the dispatch fault text."""
        if self.msg_addr is not None:return self.msg_addr,len(DISPATCH_FAULT_MESSAGE)
        base=MSG_SEG_BASE
        for _ in range(0x1000):
            if (all(base+MSG_SEG_SIZE<=s.vaddr or base>=s.vaddr+s.memsz for s in self.segments)
                    and (base+MSG_SEG_SIZE<=STACK_LO or base>=STACK_TOP)
                    and (base+MSG_SEG_SIZE<=VIRTUAL_ARENA_LO or base>=VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE)
                    and (base+MSG_SEG_SIZE<=SYNTH_PC_BASE or base>=SYNTH_PC_LIMIT)):
                break
            base+=0x1000
        else:
            raise Unsupported('cannot allocate dispatch fault message segment')
        self.segments=self.segments+(Segment(base,DISPATCH_FAULT_MESSAGE,MSG_SEG_SIZE,PF_R),)
        self.msg_addr=base
        return base,len(DISPATCH_FAULT_MESSAGE)


def _image_bytes(segments,address,length):
    for seg in segments:
        if seg.vaddr<=address and address+length<=seg.vaddr+seg.memsz:
            offset=address-seg.vaddr
            data=seg.data[offset:offset+length]
            if len(data)<length:data=data+bytes(length-len(data))
            return data,seg.flags
    return None,0


def _is_exec_target(segments,address):
    return any(seg.flags&PF_X and seg.vaddr<=address<seg.vaddr+seg.memsz for seg in segments)


def _table_candidates(synth,address,entry_size):
    """Bounded read-only pointer/jump-table targets (never writable data)."""
    if entry_size not in (4,8):return ()
    out=[]
    for i in range(MAX_TABLE_SLOTS):
        data,flags=_image_bytes(synth.segments,(address+i*entry_size)&MASK,entry_size)
        if data is None or flags&PF_W:break
        value=int.from_bytes(data,'little')
        if not _is_exec_target(synth.segments,value):break
        if value not in out:out.append(value)
        if len(out)==MAX_CANDIDATES:break
    return tuple(out)


def _dispatch(ins,facts,returns,*,synth,kind):
    """Bounded runtime-checked indirect call/jmp over proven candidate targets.

    Returns (block, edges, needs, extras) or None when no sound candidate set
    exists, in which case the caller keeps the existing singleton/refusal path.
    Any runtime value outside the proven set takes an explicit fault block that
    mirrors the reference fault (stderr message plus status 125).
    """
    if len(ins.operands)!=1:return None
    op=ins.operands[0]
    nxt=(ins.address+ins.size)&MASK
    if op.type==X86_OP_REG:
        info=REGMAP.get(ins.reg_name(op.reg))
        if info is None or info[1]!=64 or info[2]:return None
        name=info[0]
        if not facts.has(name,64,0) or facts.value(name) is not None:return None
        candidates=facts.candidate_set(name) or facts.runtime_set(name)
        if not candidates:return None
        def read_target(b):
            out=b.value(64);b.ops.append(ir.ReadReg(out,name,0));return out
    elif op.type==X86_OP_MEM:
        m=op.mem
        if m.segment or op.size!=8 or m.scale not in (1,2,4,8):return None
        base=nxt if m.base==X86_REG_RIP else (facts.value(ins.reg_name(m.base)) if m.base else 0)
        index=facts.value(ins.reg_name(m.index)) if m.index else 0
        base_name=ins.reg_name(m.base) if m.base and m.base!=X86_REG_RIP else None
        index_name=ins.reg_name(m.index) if m.index else None
        if base_name and base_name not in facts.defined:return None
        if index_name and index_name not in facts.defined:return None
        if base is None:
            # Runtime-checked object-field dispatch: initial image pointers
            # provide a bounded hypothesis set, never an unchecked target.
            if m.base==X86_REG_RIP or m.index or not base_name:return None
            candidates=synth.field_candidates(m.disp)
            if not candidates:return None
            data,flags=b'',0
        else:
            # Unknown indices are not guessed. Enumerate only a bounded read-only
            # table prefix and validate the loaded destination at runtime. The
            # checked Load still rejects unmapped/overflowing effective addresses.
            table=(base+(index*m.scale if index is not None else 0)+m.disp)&MASK
            data,flags=_image_bytes(synth.segments,table,op.size)
            if data is None or flags&PF_W:return None
            candidates=_table_candidates(synth,table,op.size)
            if not candidates:return None
        def read_target(b):
            addr=b.const(m.disp)
            if m.base==X86_REG_RIP:addr=b.binary('add',addr,b.const(nxt),64)
            elif base_name:addr=b.binary('add',addr,b.read(base_name),64)
            if index_name:addr=b.binary('add',addr,b.binary('mul',b.read(index_name),b.const(m.scale),64),64)
            out=b.value(op.size*8);b.ops.append(ir.Load(out,addr))
            return b.cast(out,64,'zext')
    else:
        return None
    keep=[]
    for candidate in candidates:
        if candidate in keep:continue
        try:
            decode(synth.image,synth.cap,candidate,allow_vector=synth.allow_vector,allow_linux_runtime=synth.allow_linux_runtime)
        except Unsupported:
            continue
        keep.append(candidate)
    candidates=tuple(keep)
    if not candidates:return None
    is_call=kind=='call'
    if is_call:
        if 'rsp' not in facts.defined:return None
        context=call_context(returns,nxt)
    else:
        context=returns
    dispatch_pcs=[synth.next() for _ in candidates]
    try_pcs=[synth.next() for _ in candidates]
    fail_pc=synth.next();exit_pc=synth.next()
    extras=[]

    def compare_block(pc,candidate,yes_pc,no_pc):
        b=Builder()
        zf=b.value('bool')
        b.ops.append(ir.Alu(b.value(64),'xor',read_target(b),b.const(candidate,64),(('zero',zf),)))
        return ir.Block(ir.Key(pc,returns),tuple(b.ops),ir.Branch(zf,ir.Key(yes_pc,returns),ir.Key(no_pc,returns)))

    main_block=compare_block(ins.address,candidates[0],dispatch_pcs[0],try_pcs[1] if len(candidates)>1 else fail_pc)
    for i in range(1,len(candidates)):
        extras.append((compare_block(try_pcs[i],candidates[i],dispatch_pcs[i],try_pcs[i+1] if i+1<len(candidates) else fail_pc),[]))
    for i,candidate in enumerate(candidates):
        # Only the successful runtime comparison makes an historical hint an
        # exact current register value. No calling-convention save assumption.
        matched=facts.put(name,candidate) if op.type==X86_OP_REG else facts
        if is_call:
            extras.append((ir.Block(ir.Key(dispatch_pcs[i],returns),(),ir.Call(ir.Key(candidate,context),nxt,'rsp')),
                           [(candidate,context,matched.push_value(nxt))]))
        else:
            extras.append((ir.Block(ir.Key(dispatch_pcs[i],returns),(),ir.Goto(ir.Key(candidate,returns))),
                           [(candidate,returns,matched)]))
    msg_addr,msg_len=synth.message()
    extras.append((ir.Block(ir.Key(fail_pc,returns),(),
                            ir.Syscall('write',(ir.Const(2,64),ir.Const(msg_addr,64),ir.Const(msg_len,64)),'rax',
                                       ir.Key(exit_pc,returns),(),(),ir.FLAGS)),
                   [(exit_pc,returns,facts)]))
    extras.append((ir.Block(ir.Key(exit_pc,returns),(),ir.Exit(ir.Const(125,64))),[]))
    return main_block,[],True,extras


def lower_multi(ins,facts,returns=(),*,allow_read=False,allow_vector=False,allow_linux_runtime=False,synth=None):
    """Lower one instruction, optionally emitting bounded runtime-checked dispatch."""
    if allow_linux_runtime and synth is not None and ins.mnemonic in ('call','jmp') and len(ins.operands)==1 and ins.operands[0].type!=X86_OP_IMM:
        result=_dispatch(ins,facts,returns,synth=synth,kind=ins.mnemonic)
        if result is not None:return result
    block,edges,needs=lower(ins,facts,returns,allow_read=allow_read,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime,synth=synth)
    if (ins.mnemonic in ('shl','sal','shr','sar') and ins.operands[1].type==X86_OP_REG
            and facts.value('rcx') is None):
        # A masked count of zero retains ALL prior flag values and definedness,
        # including on mixed incoming paths. A 32-bit write still clears high bits.
        dst,w,_=REGMAP[ins.reg_name(ins.operands[0].reg)]
        b=Builder();zero=b.value('bool')
        b.ops.append(ir.Alu(b.value(8),'and',b.read('rcx',8),b.const(w-1,8),(('zero',zero),)))
        skip=Builder();skip.write(dst,skip.read(dst,w))
        unchanged,shift=ir.Key(synth.next(),returns),ir.Key(synth.next(),returns)
        guard=ir.Block(block.key,tuple(b.ops),ir.Branch(zero,unchanged,shift))
        return guard,edges,needs,[(ir.Block(unchanged,tuple(skip.ops),block.terminator),[]),
                                 (replace(block,key=shift),[])]
    return block,edges,needs,[]


def lift_x86_image(image,*,allow_read=False,linux_entry=False,allow_vector=False,allow_linux_runtime=False,allow_unsupported_traps=False):
    if allow_unsupported_traps and not allow_linux_runtime:raise Unsupported('unsupported traps require Linux runtime')
    if getattr(image,'tls',None) is not None and not (linux_entry and allow_linux_runtime):raise Unsupported('TLS metadata requires explicit Linux runtime and entry profile')
    if (linux_entry or allow_linux_runtime) and image.machine!=62:raise Unsupported('Linux entry profile requires static x86-64 guest')
    initial=(('rsp',STACK_TOP,MASK),)+tuple((r,0,MASK) for r in LINUX_ENTRY_ZERO if linux_entry)
    cap=Cs(CS_ARCH_X86,CS_MODE_64);cap.detail=True
    if any(s.vaddr<STACK_TOP and STACK_LO<s.vaddr+s.memsz for s in image.segments):raise Unsupported('ELF overlaps synthetic stack')
    if any(s.vaddr<SYNTH_PC_LIMIT and SYNTH_PC_BASE<s.vaddr+s.memsz for s in image.segments):raise Unsupported('guest image overlaps synthetic dispatch block range')
    synth=Synth(image,cap,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime)
    entry=(image.entry,());facts_at={entry:Facts(frozenset(r for r,_,_ in initial),rax=0 if linux_entry else None,constants=tuple((r,0) for r in LINUX_ENTRY_ZERO if r!='rax') if linux_entry and allow_linux_runtime else (),track_constants=allow_linux_runtime,rsp_mod16=0 if allow_linux_runtime and linux_entry else None)};pending=[((image.entry,),entry)];queued={entry}
    insns,owners,bodies={},{},{};has_memory=False;failed={}
    # Keep guarded indirect-target history only for values that could be
    # actual instruction addresses. Never use this filter for scalar facts.
    code=tuple((seg.vaddr,seg.vaddr+len(seg.data)) for seg in image.segments if seg.flags&PF_X)
    def targets(groups):
        return tuple((name,valid) for name,values in groups
                     if (valid:=tuple(v for v in values if any(lo<=v<hi for lo,hi in code))))
    transfers=0;synthetics={}
    while pending:
        transfers+=1
        if transfers>MAX_TRANSFERS:raise Unsupported('static dataflow transfer limit exceeded')
        # Group call paths and process forward predecessors before their
        # join where possible. The fixed point still includes all backedges.
        _,node=heappop(pending);queued.remove(node);pc,returns=node
        if pc not in insns:
            if len(insns)>=100000:raise Unsupported('instruction limit exceeded')
            ins=decode(image,cap,pc,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime)
            for a in range(pc,pc+ins.size):
                if a in owners and owners[a]!=pc:raise Unsupported(f'0x{pc:x}: overlapping instruction decode')
                owners[a]=pc
            insns[pc]=ins
        try:
            body,edges,needs,extras=lower_multi(insns[pc],facts_at[node],returns,allow_read=allow_read,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime,synth=synth)
        except Unsupported as exc:
            if allow_unsupported_traps and isinstance(exc,Unimplemented):
                # Structured opt-in trap: distinct terminal, message and exit
                # status; never confused with an ordinary guest HLT.
                trap_pc=exc.pc if exc.pc is not None else pc
                trap_text=exc.text if exc.text is not None else str(exc)
                body,edges,needs,extras=ir.Block(ir.Key(pc,returns),(),ir.UnimplementedTrap(exc.kind,trap_pc,trap_text)),[],False,[]
            else:
                # Revisit only on a real incoming edge, never assume a failed
                # instruction falls through with its pre-instruction state.
                failed[node]=exc
                continue
        failed.pop(node,None)
        for old_key in synthetics.pop(node,()):del bodies[old_key]
        bodies[node]=body;has_memory|=needs
        if extras:
            edges=list(edges);synth_keys=set()
            for eblock,eedges in extras:
                ekey=(eblock.key.pc,tuple(eblock.key.context))
                if ekey in bodies:raise Unsupported('duplicate synthetic dispatch block')
                bodies[ekey]=eblock;has_memory=True;synth_keys.add(ekey)
                edges.extend(eedges)
            synthetics[node]=synth_keys
            # Synthetic blocks are already materialized; never lift them as
            # guest instructions.
            edges=[edge for edge in edges if (edge[0],tuple(edge[1])) not in synth_keys]
        if len(bodies)>ir.MAX_BLOCKS:raise Unsupported('static block limit exceeded')
        for dest,context,f in edges:
            k=(dest,context);old=facts_at.get(k)
            if f.track_constants:
                candidates,hints,history=targets(f.candidates),targets(f.runtime_targets),targets(f.stack_history)
                if (candidates,hints,history)!=(f.candidates,f.runtime_targets,f.stack_history):
                    f=replace(f,candidates=candidates,runtime_targets=hints,stack_history=history)
            if old==f:continue
            backedge=type(body.terminator) in (ir.Branch,ir.Goto) and dest<=pc
            new=f if old is None else old.join(f,backedge=backedge)
            if old is None and len(facts_at)>=MAX_CONTEXTS:raise Unsupported('static context limit exceeded')
            if old!=new:
                facts_at[k]=new
                if k not in queued:heappush(pending,(context+(dest,),k));queued.add(k)
    if failed:
        raise failed[min(failed)]
    # Preserve prior emitter's 4 MiB active-memory limit exactly.
    if has_memory and sum(s.memsz for s in image.segments if s.flags&(PF_R|PF_W))+STACK_SIZE>4*1024*1024:raise Unsupported('guest image exceeds 4 MiB emitter limit')
    vectors=tuple(ir.VRegDecl(r) for r in XMM) if any(type(op) in ir.VECTOR_EFFECTS for body in bodies.values() for op in body.effects) else ()
    program=ir.Program(tuple(ir.RegDecl(r) for r in REGS),initial,tuple((f,None) for f in ir.FLAGS),synth.segments,ir.Stack(STACK_LO,STACK_SIZE) if has_memory else None,ir.Key(image.entry),tuple(bodies[k] for k in sorted(bodies)),vectors,linux_runtime=allow_linux_runtime)
    ir.validate(program);return program

def lift_x86_dynamic(image):
    if getattr(image,'tls',None) is not None:raise Unsupported('TLS metadata unsupported by dynamic-call lifter')
    """Opt-in bounded context-insensitive direct-call graph with checked runtime returns.

    Discover and analyze code by function owner, propagate only actual reachable
    callee return facts to discovered continuation sites, never speculative
    call fallthrough. Ambiguous shared/tail-call ownership fails closed.
    """
    cap=Cs(CS_ARCH_X86,CS_MODE_64);cap.detail=True
    if any(s.vaddr<STACK_TOP and STACK_LO<s.vaddr+s.memsz for s in image.segments):raise Unsupported('ELF overlaps synthetic stack')
    root=image.entry;entry=(root,root);facts_at={entry:Facts(frozenset({'rsp'}))}
    pending=deque([entry]);queued={entry};insns={};byteowners={};owners={root:root};bodies={}
    callers={};ret_nodes={};has_memory=False
    def enqueue(key):
        if key not in queued:queued.add(key);pending.append(key)
    def flow(owner,pc,f):
        old_owner=owners.get(pc)
        if old_owner is not None and old_owner!=owner:raise Unsupported('ambiguous dynamic function ownership')
        owners[pc]=owner;k=(owner,pc);old=facts_at.get(k);new=f if old is None else old.join(f)
        if old is None and len(facts_at)>=MAX_CONTEXTS:raise Unsupported('dynamic block limit exceeded')
        if old!=new:facts_at[k]=new;enqueue(k)
    while pending:
        node=pending.popleft();queued.remove(node);owner,pc=node;facts=facts_at[node]
        if pc not in insns:
            if len(insns)>=100000:raise Unsupported('instruction limit exceeded')
            ins=decode(image,cap,pc)
            for a in range(pc,pc+ins.size):
                if a in byteowners and byteowners[a]!=pc:raise Unsupported('overlapping instruction decode')
                byteowners[a]=pc
            insns[pc]=ins
        ins=insns[pc];nxt=(pc+ins.size)&MASK;key=ir.Key(pc)
        if ins.mnemonic=='call':
            if len(ins.operands)!=1 or ins.operands[0].type!=X86_OP_IMM or bytes(ins.bytes[:1])!=b'\xe8' or ins.size!=5:raise Unsupported('only near rel32 dynamic call supported')
            if 'rsp' not in facts.defined:raise Unsupported('undefined guest RSP')
            dest=ins.operands[0].imm&MASK
            if dest==root:raise Unsupported('call to process entry unsupported')
            sites=callers.setdefault(dest,set());site=(owner,nxt)
            if site not in sites:
                sites.add(site)
                for n in ret_nodes.get(dest,()):enqueue(n)
            bodies[node]=ir.Block(key,(),ir.DynamicCall(ir.Key(dest),ir.Key(nxt),'rsp'));has_memory=True
            flow(dest,dest,facts);continue
        if ins.mnemonic=='ret':
            if ins.operands or bytes(ins.bytes)!=b'\xc3':raise Unsupported('only plain near return supported')
            if owner==root:raise Unsupported('return without approved continuation')
            if 'rsp' not in facts.defined:raise Unsupported('undefined guest RSP')
            sites=callers.get(owner,set())
            if not sites:raise Unsupported('dynamic return without discovered caller')
            ret_nodes.setdefault(owner,set()).add(node)
            bodies[node]=ir.Block(key,(),ir.DynamicRet(tuple(ir.Key(a) for _,a in sorted(sites)),'rsp'));has_memory=True
            for caller,cont in sites:flow(caller,cont,facts)
            continue
        body,edges,needs=lower(ins,facts,());bodies[node]=body;has_memory|=needs
        for dest,ctx,f in edges:
            if ctx:raise Unsupported('unexpected dynamic static context')
            flow(owner,dest,f)
    if has_memory and sum(s.memsz for s in image.segments if s.flags&(PF_R|PF_W))+STACK_SIZE>4*1024*1024:raise Unsupported('guest image exceeds 4 MiB emitter limit')
    p=ir.Program(tuple(ir.RegDecl(r) for r in REGS),(('rsp',STACK_TOP,MASK),),tuple((f,None) for f in ir.FLAGS),image.segments,ir.Stack(STACK_LO,STACK_SIZE) if has_memory else None,ir.Key(root),tuple(bodies[k] for k in sorted(bodies)))
    ir.validate(p);return p
