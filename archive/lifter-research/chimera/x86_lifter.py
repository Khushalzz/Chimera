"""x86-64 ELF admission and lifting into typed guest IR."""
from collections import deque
from dataclasses import dataclass,replace
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_FS
from .elf import load_elf, PF_R, PF_W
from .memory import STACK_TOP, STACK_SIZE, VIRTUAL_ARENA_LO, VIRTUAL_ARENA_SIZE
from .ir import schema as ir

STACK_LO = STACK_TOP - STACK_SIZE
MAX_CALL_DEPTH = 8
MAX_CONTEXTS = 100000
MAX_STACK_FACTS = 64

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
VECTOR_FORMS={'pxor':(0x66,0xef),'xorps':(None,0x57),'pand':(0x66,0xdb),'por':(0x66,0xeb),'movd':(0x66,0x6e),'punpcklbw':(0x66,0x60),'pshuflw':(0xf2,0x70),'pshufd':(0x66,0x70),'movdqu':(0xf3,(0x6f,0x7f)),'movdqa':(0x66,(0x6f,0x7f)),'movups':(None,(0x10,0x11)),'movaps':(None,(0x28,0x29))}
LOGIC_FLAGS=frozenset(ir.FLAGS)-{'AF'}
ALL_FLAGS=frozenset(ir.FLAGS)
class Unsupported(ValueError):pass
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
    def mmap_result(self,name):
        return self.track_constants and name in self.defined and name in self.mmap_results
    def stack_alias(self,name):
        if not self.track_constants or name not in self.defined:return None
        return 0 if name=='rsp' else dict(self.stack_aliases).get(name)
    # Relative to current RSP, not an assumed absolute entry address.
    # Retain only exact qwords, bound to active nonnegative offsets.
    def clear_stack(self):return replace(self,stack_values=())
    def shift_stack(self,delta):
        if not self.track_constants or delta is None or abs(delta)>STACK_SIZE:return replace(self,stack_values=(),stack_aliases=(),rsp_mod16=None)
        return replace(self,stack_values=tuple((offset-delta,value) for offset,value in self.stack_values if 0<=offset-delta<=STACK_SIZE-8),
                       stack_aliases=tuple((name,offset-delta) for name,offset in self.stack_aliases if -STACK_SIZE<=offset-delta<=STACK_SIZE),
                       rsp_mod16=None if self.rsp_mod16 is None else (self.rsp_mod16+delta)%16)
    def push_value(self,value):
        state=self.shift_stack(-8)
        if not self.track_constants or value is None:return state
        return replace(state,stack_values=((0,value&MASK),)+state.stack_values[:MAX_STACK_FACTS-1])
    def pop_value(self):
        value=dict(self.stack_values).get(0) if self.track_constants else None
        return value,self.shift_stack(8)
    def store_relative(self,offset,width):
        if offset is None or not -STACK_SIZE<=offset<=STACK_SIZE:return self.clear_stack()
        return replace(self,stack_values=tuple((start,value) for start,value in self.stack_values if start+8<=offset or offset+width<=start))
    def flag_value(self,name):
        return dict(self.flag_values).get(name) if self.track_constants and name in self.flags else None
    # RSP remains deliberately untracked because implicit stack operations
    # and process-entry profiles can change it without a scalar write.
    def value(self,r):
        if r not in self.defined:return None
        if r=='rax':return self.rax
        return dict(self.constants).get(r) if self.track_constants and r!='rsp' else None
    def with_vector(self,name):return Facts(self.defined,self.flags,self.rax,self.partial,self.vectors|{name},self.constants,self.track_constants,self.flag_values,self.stack_values,self.stack_aliases,self.mmap_results,self.rsp_mod16)
    def known(self,r):return MASK if r in self.defined else dict(self.partial).get(r,0)
    def has(self,r,w=64,lsb=0):
        m=ir.mask(w)<<lsb;return (self.known(r)&m)==m
    def with_flags(self,flags,values=()):
        known=frozenset(flags);values=dict(values)
        tracked=tuple((name,values[name]) for name in ir.FLAGS if self.track_constants and name in known and type(values.get(name)) is bool)
        return Facts(self.defined,known,self.rax,self.partial,self.vectors,self.constants,self.track_constants,tracked,self.stack_values,self.stack_aliases,self.mmap_results,self.rsp_mod16)
    def join(self,other):
        masks={r:self.known(r)&other.known(r) for r in REGS}
        full=frozenset(r for r,m in masks.items() if m==MASK);partial=tuple((r,m) for r,m in masks.items() if 0<m<MASK)
        track=self.track_constants and other.track_constants
        constants=tuple((r,self.value(r)) for r in REGS if track and r not in ('rax','rsp') and r in full and self.value(r) is not None and self.value(r)==other.value(r))
        flags=self.flags&other.flags
        values=tuple((name,self.flag_value(name)) for name in ir.FLAGS if track and name in flags and self.flag_value(name) is not None and self.flag_value(name)==other.flag_value(name))
        slots=tuple((offset,value) for offset,value in self.stack_values if track and (offset,value) in other.stack_values)
        aliases=tuple((name,offset) for name,offset in self.stack_aliases if track and name in full and (name,offset) in other.stack_aliases)
        return Facts(full,flags,self.rax if 'rax' in full and self.rax==other.rax else None,partial,self.vectors&other.vectors,constants,track,values,slots,aliases,(self.mmap_results&other.mmap_results&full) if track else frozenset(),self.rsp_mod16 if track and 'rsp' in full and self.rsp_mod16==other.rsp_mod16 else None)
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
        result=Facts(full,self.flags,rax,tuple((r,parts[r]) for r in REGS if r in parts),self.vectors,tuple((r,constants[r]) for r in REGS if r in constants),self.track_constants,self.flag_values,self.stack_values,tuple((r,aliases[r]) for r in REGS if r in aliases),mapped,self.rsp_mod16)
        return result.shift_stack(stack_delta if w==64 and lsb==0 else None) if dst=='rsp' else result
    def forget(self,dst):
        return Facts(self.defined-{dst},self.flags,None if dst=='rax' else self.rax,tuple((r,m) for r,m in self.partial if r!=dst),self.vectors,tuple((r,v) for r,v in self.constants if r!=dst),self.track_constants,self.flag_values,() if dst=='rsp' else self.stack_values,() if dst=='rsp' else tuple((r,a) for r,a in self.stack_aliases if r!=dst),self.mmap_results-{dst},None if dst=='rsp' else self.rsp_mod16)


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
    i=0
    if form[0] is not None:
        if raw[0]!=form[0]:return False
        i=1
    if i<len(raw) and 0x40<=raw[i]<=0x47:i+=1
    codes=form[1] if isinstance(form[1],tuple) else (form[1],)
    if len(raw)<i+3 or raw[i]!=0x0f or raw[i+1] not in codes:return False
    mod=raw[i+2]>>6
    if ins.mnemonic in ('movdqu','movdqa','movups','movaps'):
        return mod!=3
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

def decode(image, cap, pc,*,allow_vector=False,allow_linux_runtime=False):
    try:
        raw = image.read_exec(pc, 15)
        insn = next(cap.disasm(raw, pc, count=1), None)
    except (ValueError, TypeError) as exc:
        raise Unsupported(f'0x{pc:x}: instruction outside executable bytes') from exc
    if insn is None or insn.address != pc:
        raise Unsupported(f'0x{pc:x}: cannot decode instruction')
    if fs_load_disp(insn) is not None:
        if allow_linux_runtime:return insn
        raise Unsupported(f'0x{pc:x}: virtual FS load disabled')
    if insn.mnemonic in VECTOR_FORMS:
        if allow_vector and vector_encoding(insn):return insn
        raise Unsupported(f'0x{pc:x}: unsupported or disabled vector encoding')
    prefixes=[x for x in insn.prefix if x]
    # Exact Intel multi-byte no-op padding: 66 90 or 0F 1F /0 with only 66/CS prefixes.
    nop_padding=(insn.mnemonic=='nop' and all(x in (0x66,0x2e) for x in prefixes) and (bytes(insn.bytes)==b'\x66\x90' or (tuple(insn.opcode[:2])==(0x0f,0x1f) and ((insn.modrm>>3)&7)==0)))
    if prefixes and not nop_padding and (prefixes!=[0x66] or not (insn.mnemonic in ('mov','lea','movzx','movsx','add','sub','and','or','xor','cmp','test','not','neg','inc','dec','imul','shl','sal','shr','sar') or insn.mnemonic.startswith('cmov'))):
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

def lower(ins,facts,returns=(),*,allow_read=False,allow_vector=False,allow_linux_runtime=False):
    """Decode one admitted instruction into typed effects and a terminator."""
    b=Builder();ops,mn=ins.operands,ins.mnemonic;nxt=(ins.address+ins.size)&MASK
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
        if mn=='movd':
            check(2);dst=xmm(ops[0])
            if ops[1].type!=X86_OP_REG:err('only MOVD r32 to XMM supported')
            scalar,_=read(ops[1],32);v=b.vector();b.ops.append(ir.VMovD(v,scalar))
        elif mn in ('pxor','xorps'):
            check(2);dst=xmm(ops[0]);src=xmm(ops[1])
            if dst==src:
                # Exact legacy register-only zero idiom has no input dependence.
                v=b.vector();b.ops.append(ir.VConst(v,bytes(16)))
            else:
                a,c=vr(ops[0]),vr(ops[1]);v=b.vector()
                b.ops.append(ir.VXor(v,a,c))
        elif mn in ('pand','por'):
            check(2);dst=xmm(ops[0]);a,c=vr(ops[0]),vr(ops[1]);v=b.vector()
            b.ops.append((ir.VAnd if mn=='pand' else ir.VOr)(v,a,c))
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
        out=b.value(64);b.ops.append(ir.Pop64(out,'rsp'));b.write(dst,out);known,after=facts.pop_value();return go(nxt,after.put(dst,known),True)
    if mn in ('mov','movabs'):
        check(2)
        if ops[0].type==X86_OP_MEM:
            w=ops[0].size*8
            if w not in (8,16,32,64) or ops[1].type==X86_OP_MEM:err('unsupported store')
            v,_=read(ops[1],w);b.ops.append(ir.Store(addr(ops[0]),v));return go(nxt,after_store(ops[0],w//8),True)
        dst,w,lsb=reg(ops[0]);v,k=read(ops[1],w);b.write(dst,v,lsb)
        alias=facts.stack_alias(ins.reg_name(ops[1].reg)) if w==64 and ops[1].type==X86_OP_REG else None
        mapped=w==64 and ops[1].type==X86_OP_REG and facts.mmap_result(ins.reg_name(ops[1].reg))
        return go(nxt,facts.put(dst,k,w=w,lsb=lsb,stack_alias=alias,mmap_result=mapped))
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
    if mn=='imul':
        if len(ops) not in (2,3):err('one-operand double-width IMUL unsupported')
        dst,w,lsb=reg(ops[0]);a,av=read(ops[0] if len(ops)==2 else ops[1],w);c,cv=read(ops[-1],w)
        v=b.binary('mul',a,c,w);b.write(dst,v,lsb);k=None if av is None or cv is None else (av*cv)&ir.mask(w)
        for flag in ir.FLAGS:b.ops.append(ir.WriteFlag(flag,None))
        return go(nxt,facts.put(dst,k,w=w,lsb=lsb).with_flags(()))
    if mn in ('shl','sal','shr','sar'):
        check(2);dst,w,lsb=reg(ops[0]);a,k=read(ops[0],w)
        if w not in (32,64) or ops[1].type!=X86_OP_IMM:err('only 32/64-bit immediate shifts supported')
        count=ops[1].imm&(w-1)
        if count==0:b.write(dst,a,lsb);return go(nxt,facts.put(dst,k,w=w,lsb=lsb))
        op={'shl':'shl','sal':'shl','shr':'lshr','sar':'ashr'}[mn]
        v=b.binary(op,a,b.const(count,w),w);b.binary('or',v,b.const(0,w),w,True)
        for flag in ('CF','OF','AF'):b.ops.append(ir.WriteFlag(flag,None))
        if k is not None:
            if op=='ashr' and k&(1<<(w-1)):k-=1<<w
            k=((k<<count) if op=='shl' else (k>>count))&ir.mask(w)
        b.write(dst,v,lsb);return go(nxt,facts.put(dst,k,w=w,lsb=lsb).with_flags(('ZF','SF','PF')))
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
        if len(returns)>=MAX_CALL_DEPTH:err('static call depth exceeds limit (recursive calls unsupported)')
        context=returns+(nxt,)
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
        services={1:('write',('rdi','rsi','rdx')),60:('exit',('rdi',))}
        if allow_read:services[0]=('read',('rdi','rsi','rdx'))
        if allow_linux_runtime:
            if bytes(ins.bytes)!=b'\x0f\x05':err('unsupported Linux syscall encoding')
            services.update({9:('mmap_anon',('rdi','rsi','rdx','r10','r8','r9')),
                             158:('arch_prctl',('rdi','rsi')),218:('set_tid_address',('rdi',)),
                             7:('poll_stdio',('rdi','rsi','rdx')),2:('open_denied',('rdi','rsi','rdx')),
                             16:('ioctl_nontty',('rdi','rsi','rdx')),20:('writev_stdio',('rdi','rsi','rdx')),
                             231:('exit',('rdi',))})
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
        if service=='read' and not disjoint_stack(facts.value('rsi'),facts.value('rdx')):after=after.clear_stack()
        if service=='arch_prctl' and facts.value('rdi')!=0x1002 and not disjoint_stack(facts.value('rsi'),8):after=after.clear_stack()
        if service=='poll_stdio' and not disjoint_stack(facts.value('rdi'),24):after=after.clear_stack()
        args=tuple(b.read(r) for r in regs)
        return block(ir.Syscall(service,args,'rax',ir.Key(nxt,returns),(('rcx',b.const(nxt)),),('r11',),ir.FLAGS),[(nxt,returns,after)],True)
    err('instruction unsupported')

def lift_x86_image(image,*,allow_read=False,linux_entry=False,allow_vector=False,allow_linux_runtime=False):
    if getattr(image,'tls',None) is not None and not (linux_entry and allow_linux_runtime):raise Unsupported('TLS metadata requires explicit Linux runtime and entry profile')
    if (linux_entry or allow_linux_runtime) and image.machine!=62:raise Unsupported('Linux entry profile requires static x86-64 guest')
    initial=(('rsp',STACK_TOP,MASK),)+tuple((r,0,MASK) for r in LINUX_ENTRY_ZERO if linux_entry)
    cap=Cs(CS_ARCH_X86,CS_MODE_64);cap.detail=True
    if any(s.vaddr<STACK_TOP and STACK_LO<s.vaddr+s.memsz for s in image.segments):raise Unsupported('ELF overlaps synthetic stack')
    entry=(image.entry,());facts_at={entry:Facts(frozenset(r for r,_,_ in initial),rax=0 if linux_entry else None,constants=tuple((r,0) for r in LINUX_ENTRY_ZERO if r!='rax') if linux_entry and allow_linux_runtime else (),track_constants=allow_linux_runtime,rsp_mod16=0 if allow_linux_runtime and linux_entry else None)};pending=deque([entry]);queued={entry}
    insns,owners,bodies={},{},{};has_memory=False
    while pending:
        node=pending.popleft();queued.remove(node);pc,returns=node
        if pc not in insns:
            if len(insns)>=100000:raise Unsupported('instruction limit exceeded')
            ins=decode(image,cap,pc,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime)
            for a in range(pc,pc+ins.size):
                if a in owners and owners[a]!=pc:raise Unsupported(f'0x{pc:x}: overlapping instruction decode')
                owners[a]=pc
            insns[pc]=ins
        body,edges,needs=lower(insns[pc],facts_at[node],returns,allow_read=allow_read,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime);bodies[node]=body;has_memory|=needs
        for dest,context,f in edges:
            k=(dest,context);old=facts_at.get(k);new=f if old is None else old.join(f)
            if old is None and len(facts_at)>=MAX_CONTEXTS:raise Unsupported('static context limit exceeded')
            if old!=new:
                facts_at[k]=new
                if k not in queued:pending.append(k);queued.add(k)
    # Preserve prior emitter's 4 MiB active-memory limit exactly.
    if has_memory and sum(s.memsz for s in image.segments if s.flags&(PF_R|PF_W))+STACK_SIZE>4*1024*1024:raise Unsupported('guest image exceeds 4 MiB emitter limit')
    vectors=tuple(ir.VRegDecl(r) for r in XMM) if any(type(op) in ir.VECTOR_EFFECTS for body in bodies.values() for op in body.effects) else ()
    program=ir.Program(tuple(ir.RegDecl(r) for r in REGS),initial,tuple((f,None) for f in ir.FLAGS),image.segments,ir.Stack(STACK_LO,STACK_SIZE) if has_memory else None,ir.Key(image.entry),tuple(bodies[k] for k in sorted(bodies)),vectors,linux_runtime=allow_linux_runtime)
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
