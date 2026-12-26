"""Lazy block-native JIT for admitted owned scalar and opt-in v128 guest IR fixtures.
No guest machine bytes executed directly; no guest address is a host pointer.
"""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass
import ctypes,math,time
from .ir import schema as s
from .elf import Segment,PF_R,PF_W
from .memory import GuestMemory,MemoryFault
from .virtual_stdin import input_for_program
from .virtual_linux_runtime import VirtualLinuxRuntime
from .virtual_linux_stdio import poll_stdio,open_denied,ioctl_nontty,writev_stdio
from .jit import _backend,BackendUnavailable,backend_status

MAX_BLOCKS=512
MAX_STEPS=1_000_000
MAX_OUTPUT=4*1024*1024
FAULT=0xffffffff
EXIT=0xfffffffe
WRITE=0xfffffffd
MEMFAULT=0xfffffffc
CALL=0xfffffffb
RET=0xfffffffa
STACKFAULT=0xfffffff9
READ=0xfffffff8
ARCH_PRCTL=0xfffffff7
SET_TID=0xfffffff6
MMAP_ANON=0xfffffff5
GUESTTRAP=0xfffffff4
UNIMPL=0xffffffee
POLL_STDIO=0xfffffff3
OPEN_DENIED=0xfffffff2
IOCTL_NONTTY=0xfffffff1
WRITEV_STDIO=0xfffffff0
TARGETFAULT=0xffffffef
SYSCALL_MARKERS={'read':READ,'write':WRITE,'arch_prctl':ARCH_PRCTL,'set_tid_address':SET_TID,'mmap_anon':MMAP_ANON,'poll_stdio':POLL_STDIO,'open_denied':OPEN_DENIED,'ioctl_nontty':IOCTL_NONTTY,'writev_stdio':WRITEV_STDIO}
LOAD_CB=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_uint64,ctypes.c_uint32)
STORE_CB=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_uint64,ctypes.c_uint32,ctypes.c_uint64)
VLOAD_CB=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_uint64,ctypes.c_uint32)
VSTORE_CB=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_uint64,ctypes.c_uint32,ctypes.c_uint64,ctypes.c_uint64)
FSLOAD_CB=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_int64,ctypes.c_uint32)
SCALAR=(s.ReadReg,s.WriteReg,s.ReadFlag,s.WriteFlag,s.Alu,s.Cast,s.BoolNot,s.Select,s.Load,s.Store,s.Push64,s.Pop64)
TERMS=(s.Goto,s.Branch,s.Exit,s.Syscall,s.Call,s.Ret,s.LinkCall,s.LinkRet,s.GuestTrap,s.UnimplementedTrap)
class DBTUnsupported(ValueError):pass
class DBTFault(ValueError):pass
class DBTUnimplemented(DBTFault):
    """An admitted-by-opt-in unimplemented instruction or service was reached."""

@dataclass(frozen=True)
class DBTResult:
    status:int
    stdout:bytes
    stderr:bytes
    steps:int
    fault:str|None
    compiled_blocks:int
    hot_counts:tuple[tuple[int,int],...]
    memory_reads:int=0
    memory_writes:int=0
    compiled_regions:int=0
    region_hits:int=0
    region_fallbacks:int=0
    region_prepared:int=0
    region_shadow_checks:int=0

def admit(p:s.Program,*,allow_vectors:bool=False,allow_linux_runtime:bool=False)->None:
    s.validate(p)
    if type(allow_linux_runtime) is not bool:raise ValueError('invalid DBT Linux runtime mode')
    if p.linux_runtime and not allow_linux_runtime:raise DBTUnsupported('virtual Linux runtime unsupported by DBT without explicit opt-in')
    if type(allow_vectors) is not bool:raise ValueError('invalid DBT vector mode')
    if s.has_vector_ir(p) and not allow_vectors:raise DBTUnsupported('v128 DBT lowering unsupported without explicit opt-in')
    if len(p.blocks)>MAX_BLOCKS:raise DBTUnsupported('DBT block cap exceeded')
    for b in p.blocks:
        if type(b.terminator) not in TERMS:raise DBTUnsupported(f'DBT unsupported terminator {type(b.terminator).__name__}')
        if type(b.terminator) is s.Syscall and b.terminator.service not in SYSCALL_MARKERS:raise DBTUnsupported('DBT syscall service not implemented')
        for op in b.effects:
            if type(op) not in SCALAR and not (allow_vectors and type(op) in s.VECTOR_EFFECTS) and not (p.linux_runtime and allow_linux_runtime and type(op) in (s.FSLoad,s.CheckTarget)):raise DBTUnsupported(f'DBT unsupported effect {type(op).__name__}')

class GuestState:
    """Fixed value/known-mask arrays; Python GuestMemory owns bounded byte mappings."""
    def __init__(self,p):
        self.widths={r.name:r.width for r in p.registers};self.regs={r.name:i for i,r in enumerate(p.registers)}
        n=len(self.regs);self.known={name:n+i for name,i in self.regs.items()}
        self.flags={name:2*n+i for i,name in enumerate(s.FLAGS)}
        self.flag_known={name:2*n+len(s.FLAGS)+i for i,name in enumerate(s.FLAGS)}
        self.exit_slot=2*n+2*len(s.FLAGS);self.arg_slots=tuple(range(self.exit_slot+1,self.exit_slot+4))
        self.mem_slot=self.exit_slot+4
        self.vector_mode=s.has_vector_ir(p)
        self.runtime_mode=p.linux_runtime
        # Append vector slots; existing scalar-only ABI/layout is unchanged.
        start=self.exit_slot+5
        self.vector_slots={r.name:(start+3*i,start+3*i+1,start+3*i+2)
                           for i,r in enumerate(p.vector_registers)}
        nwords=start
        if self.vector_mode:
            nwords+=3*len(self.vector_slots)
            self.vector_mem_slots=(nwords,nwords+1)
            self.named_fault_slot=nwords+2
            nwords+=3
        # Preserve every preexisting scalar/vector slot index. Only the
        # opt-in runtime needs three additional syscall argument words.
        if self.runtime_mode:
            self.arg_slots+=tuple(range(nwords,nwords+3));nwords+=3
        self.words=(ctypes.c_uint64*nwords)()
        for name,data in p.initial_vectors:
            if data is not None:
                lo,hi,known=self.vector_slots[name]
                self.words[lo]=int.from_bytes(data[:8],'little')
                self.words[hi]=int.from_bytes(data[8:],'little')
                self.words[known]=1
        for name,v,k in p.initial_regs:self.words[self.regs[name]]=v;self.words[self.known[name]]=k
        for name,v in p.initial_flags:
            if v is not None:self.words[self.flags[name]]=int(v);self.words[self.flag_known[name]]=1
        segments=list(p.segments);self.stack=p.stack
        if p.stack:segments.append(Segment(p.stack.base,b'',p.stack.size,PF_R|PF_W))
        self.memory=GuestMemory(segments);self.pc=p.entry
        self.runtime=VirtualLinuxRuntime(self.memory) if self.runtime_mode else None
        self.stack_defined=bytearray(p.stack.size) if p.stack else None
        if p.stack is not None and p.stack.initial:
            n=len(p.stack.initial);self.memory.write(p.stack.top-n,p.stack.initial)
            self.stack_defined[-n:]=b"\x01"*n
        self.memory_error=None;self.memory_reads=0;self.memory_writes=0
        # These trusted function pointers are supplied by the host, never by guest values.
        self.load_cb=LOAD_CB(self._load_callback);self.store_cb=STORE_CB(self._store_callback)
        self.vload_cb=VLOAD_CB(self._vload_callback) if self.vector_mode else None
        self.vstore_cb=VSTORE_CB(self._vstore_callback) if self.vector_mode else None
        self.fsload_cb=FSLOAD_CB(self._fsload_callback) if self.runtime_mode else None
    def set_reg(self,name,value):
        m=s.mask(self.widths[name]);self.words[self.regs[name]]=value&m;self.words[self.known[name]]=m
    def read_reg64(self,name):
        if self.words[self.known[name]]!=s.mask(64):raise DBTFault(f'undefined guest register {name}')
        return int(self.words[self.regs[name]])
    def push64(self,name,value):
        sp=self.read_reg64(name);st=self.stack
        if st is None or not st.base+8<=sp<=st.top:raise DBTFault('synthetic stack bounds fault')
        self.store_memory(sp-8,8,value);self.memory_writes+=1
        self.set_reg(name,sp-8)
    def peek64(self,name):
        sp=self.read_reg64(name);st=self.stack
        if st is None or not st.base<=sp<=st.top-8:raise DBTFault('synthetic stack bounds fault')
        value=int.from_bytes(self.read_memory(sp,8),'little');self.memory_reads+=1
        return value
    def advance64(self,name):
        self.set_reg(name,self.read_reg64(name)+8)
    def _stack_offset(self,addr,count):
        st=self.stack
        return addr-st.base if st and st.base<=addr<st.top and count<=st.top-addr else None
    def read_memory(self,addr,count):
        if count==0:return b''
        try:data=self.memory.read(addr,count)
        except MemoryFault as e:raise DBTFault(f'guest memory fault at PC 0x{self.pc.pc:x}: {e}') from e
        off=self._stack_offset(addr,count)
        if off is not None and 0 in self.stack_defined[off:off+count]:raise DBTFault('undefined synthetic stack read')
        return data
    def store_bytes(self,addr,data):
        self.memory.write(addr,data)
        off=self._stack_offset(addr,len(data))
        if off is not None:self.stack_defined[off:off+len(data)]=b'\x01'*len(data)
    def store_memory(self,addr,width,value):
        if width not in (1,2,4,8):raise DBTFault('unsupported DBT memory width')
        data=(value&s.mask(8*width)).to_bytes(width,'little')
        try:self.store_bytes(addr,data)
        except MemoryFault as e:raise DBTFault(f'guest memory fault at PC 0x{self.pc.pc:x}: {e}') from e
    def _load_callback(self,addr,width):
        # No Python exception may escape a ctypes callback: the native result is explicit.
        try:
            if width not in (1,2,4,8):raise DBTFault('unsupported DBT memory width')
            self.words[self.mem_slot]=int.from_bytes(self.read_memory(addr,width),'little')
            self.memory_reads+=1;return 1
        except DBTFault as e:self.memory_error=str(e);return 0
        except BaseException:self.memory_error='DBT memory service failed';return 0
    def _store_callback(self,addr,width,value):
        try:self.store_memory(addr,width,value);self.memory_writes+=1;return 1
        except DBTFault as e:self.memory_error=str(e);return 0
        except BaseException:self.memory_error='DBT memory service failed';return 0
    def _fsload_callback(self,disp,width):
        try:
            try:addr=self.runtime.fs_address(disp,width)
            except MemoryFault as e:raise DBTFault('invalid virtual FS read') from e
            self.words[self.mem_slot]=int.from_bytes(self.read_memory(addr,width),'little')
            self.memory_reads+=1;return 1
        except DBTFault as e:self.memory_error=str(e);return 0
        except BaseException:self.memory_error='DBT virtual FS service failed';return 0
    def _vector_alignment(self,addr,alignment):
        if alignment not in (1,16):raise DBTFault('unsupported DBT vector alignment')
        if addr%alignment:raise DBTFault(f'guest vector alignment fault at PC 0x{self.pc.pc:x}')
    def _vload_callback(self,addr,alignment):
        try:
            self._vector_alignment(addr,alignment)
            data=self.read_memory(addr,16)
            lo,hi=self.vector_mem_slots
            self.words[lo]=int.from_bytes(data[:8],'little')
            self.words[hi]=int.from_bytes(data[8:],'little')
            self.memory_reads+=1;return 1
        except DBTFault as e:self.memory_error=str(e);return 0
        except BaseException:self.memory_error='DBT memory service failed';return 0
    def _vstore_callback(self,addr,alignment,lo,hi):
        try:
            self._vector_alignment(addr,alignment)
            data=lo.to_bytes(8,'little')+hi.to_bytes(8,'little')
            try:self.store_bytes(addr,data)
            except MemoryFault as e:raise DBTFault(f'guest memory fault at PC 0x{self.pc.pc:x}: {e}') from e
            self.memory_writes+=1;return 1
        except DBTFault as e:self.memory_error=str(e);return 0
        except BaseException:self.memory_error='DBT memory service failed';return 0
    def close(self):
        self.load_cb=None;self.store_cb=None;self.vload_cb=None;self.vstore_cb=None;self.fsload_cb=None

class NativeBlock:
    def __init__(self,engine,module,fn,owns_engine=True,named_faults=()):
        self.engine,self.module,self.fn=engine,module,fn
        self.owns_engine=owns_engine;self.named_faults=tuple(named_faults)
    def __call__(self,state):
        if self.fn is None:raise RuntimeError('closed native block')
        args=[state.words,state.load_cb,state.store_cb]
        if state.vector_mode:
            state.words[state.named_fault_slot]=0
            args.extend((state.vload_cb,state.vstore_cb))
        if state.runtime_mode:args.append(state.fsload_cb)
        return int(self.fn(*args))
    def close(self):
        # No ctypes function may be called once its code has been released.
        self.fn=None;self.module=None
        engine,self.engine=self.engine,None
        if self.owns_engine and engine is not None:engine.close()

class SharedEngine:
    """One run's LLVM engine; no global code cache or guest-derived host names."""
    def __init__(self):
        self.backend=_backend()
        llvm,_,tm,_=self.backend
        self.engine=llvm.create_mcjit_compiler(llvm.parse_assembly(''),tm)
        self.symbols=set()
    def add(self,module,name):
        if self.engine is None or name in self.symbols:raise BackendUnavailable('invalid DBT engine/symbol state')
        # Ownership moves to the engine. Retain all modules until this run ends.
        self.engine.add_module(module)
        self.symbols.add(name)
        self.engine.finalize_object()
        addr=self.engine.get_function_address(name)
        if not addr:raise BackendUnavailable('LLVM did not produce callable block')
        return addr
    def close(self):
        engine,self.engine=self.engine,None
        if engine is not None:engine.close()
        self.symbols.clear();self.backend=None

def _compile(block,state,indices,shared=None,*,emit_object=False,region_symbol=False):
    if type(emit_object) is not bool or (emit_object and shared is not None):raise ValueError('object emission requires an isolated compiler')
    if type(region_symbol) is not bool or (region_symbol and (shared is None or state.vector_mode or state.runtime_mode)):raise ValueError('invalid region compilation mode')
    llvm,ir,tm,triple=_backend() if shared is None else shared.backend
    symbol='chimera_block' if shared is None else (f'chimera_region_{indices[block.key]}' if region_symbol else f'chimera_block_{indices[block.key]}')
    i64=ir.IntType(64);i32=ir.IntType(32);i1=ir.IntType(1)
    mod=ir.Module(name='chimera_dbt');mod.triple=triple;mod.data_layout=str(tm.target_data)
    load_ty=ir.FunctionType(i32,[i64,i32]).as_pointer()
    store_ty=ir.FunctionType(i32,[i64,i32,i64]).as_pointer()
    argtypes=[i64.as_pointer(),load_ty,store_ty]
    if state.vector_mode:
        argtypes.extend((ir.FunctionType(i32,[i64,i32]).as_pointer(),
                         ir.FunctionType(i32,[i64,i32,i64,i64]).as_pointer()))
    fsload_index=None
    if state.runtime_mode:
        fsload_index=len(argtypes);argtypes.append(ir.FunctionType(i32,[i64,i32]).as_pointer())
    fn=ir.Function(mod,ir.FunctionType(i32,argtypes),name=symbol)
    entry=fn.append_basic_block('entry');bad=fn.append_basic_block('undefined_state');bad_mem=fn.append_basic_block('checked_memory_fault');bad_stack=fn.append_basic_block('checked_stack_fault')
    ir.IRBuilder(bad).ret(ir.Constant(i32,FAULT));ir.IRBuilder(bad_mem).ret(ir.Constant(i32,MEMFAULT));ir.IRBuilder(bad_stack).ret(ir.Constant(i32,STACKFAULT))
    b=ir.IRBuilder(entry);values={};vvalues={};guards=0;named_faults=[]
    def const(v,ty=i64):return ir.Constant(ty,v)
    def ty(t):return i1 if t=='bool' else ir.IntType(t)
    def ptr(slot):return b.gep(fn.args[0],[const(slot,i32)],inbounds=True)
    def get(slot):return b.load(ptr(slot))
    def put(slot,v):b.store(v,ptr(slot))
    def as64(v):return v if v.type==i64 else b.zext(v,i64)
    def atom(a):return const(int(a.value),ty(a.ty)) if type(a) is s.Const else values[a.id]
    def define(v,result):values[v.id]=result
    def guard(ok,fault_block=None,*,message=None):
        nonlocal guards
        guards+=1;follow=fn.append_basic_block(f'checked{guards}')
        if state.vector_mode and message is not None:
            # Only trusted static IR effects supply diagnostic text. A run-local
            # integer token identifies the guard, not a host pointer or address.
            named_faults.append(message)
            fault_block=fn.append_basic_block(f'named_fault{guards}')
            fb=ir.IRBuilder(fault_block)
            fp=fb.gep(fn.args[0],[const(state.named_fault_slot,i32)],inbounds=True)
            fb.store(const(len(named_faults)),fp);fb.ret(const(FAULT,i32))
        b.cbranch(ok,follow,bad if fault_block is None else fault_block);b.position_at_end(follow)
    # Explicit guest byte ordering avoids target-endian integer/vector bitcasts.
    i8=ir.IntType(8);vty=ir.VectorType(i8,16);maskty=ir.VectorType(i32,16)
    def bytes_vector(lo,hi):
        result=ir.Constant(vty,[0]*16)
        for lane in range(16):
            word=lo if lane<8 else hi
            byte=b.trunc(b.lshr(word,const(8*(lane%8))),i8)
            result=b.insert_element(result,byte,const(lane,i32))
        return result
    def vector_words(value):
        words=[]
        for half in range(2):
            word=const(0)
            for lane in range(8):
                byte=b.extract_element(value,const(8*half+lane,i32))
                word=b.or_(word,b.shl(b.zext(byte,i64),const(8*lane)))
            words.append(word)
        return tuple(words)
    def shuffle(a,c,lanes):
        return b.shuffle_vector(a,c,ir.Constant(maskty,lanes))
    def nz(v):return b.icmp_unsigned('!=',v,const(0,v.type))
    def stack_pointer(name,pushing):
        guard(b.icmp_unsigned('==',get(state.known[name]),const(s.mask(64))),message=f'undefined guest register {name}')
        sp=get(state.regs[name]);st=state.stack
        # The schema requires a declared 64-bit stack register and stack mapping.
        if st is None or st.size<8:
            guard(const(0,i1),bad_stack);return sp
        lo,hi=(st.base+8,st.top) if pushing else (st.base,st.top-8)
        guard(b.and_(b.icmp_unsigned('>=',sp,const(lo)),b.icmp_unsigned('<=',sp,const(hi))),bad_stack)
        return sp
    for op in block.effects:
        if type(op) is s.ReadReg:
            field=s.mask(op.out.ty)<<op.lsb;k=get(state.known[op.reg])
            guard(b.icmp_unsigned('==',b.and_(k,const(field)),const(field)),message=f'undefined guest register {op.reg}')
            v=get(state.regs[op.reg]);v=b.lshr(v,const(op.lsb)) if op.lsb else v
            define(op.out,v if op.out.ty==64 else b.trunc(v,ty(op.out.ty)))
        elif type(op) is s.WriteReg:
            v=as64(atom(op.src));full=s.mask(state.widths[op.reg]);field=s.mask(op.src.ty)<<op.lsb
            if op.policy in ('replace','zero_extend'):
                put(state.regs[op.reg],v);put(state.known[op.reg],const(full))
            else:
                old=get(state.regs[op.reg]);k=get(state.known[op.reg]);shifted=b.shl(v,const(op.lsb)) if op.lsb else v
                put(state.regs[op.reg],b.or_(b.and_(old,const(full^field)),shifted));put(state.known[op.reg],b.or_(k,const(field)))
        elif type(op) is s.ReadFlag:
            guard(nz(get(state.flag_known[op.name])),message=f'undefined architecture flag {op.name}');define(op.out,b.trunc(get(state.flags[op.name]),i1))
        elif type(op) is s.WriteFlag:
            if op.src is None:put(state.flag_known[op.name],const(0))
            else:put(state.flags[op.name],as64(atom(op.src)));put(state.flag_known[op.name],const(1))
        elif type(op) is s.Alu:
            a,c=atom(op.lhs),atom(op.rhs);t=a.type;w=op.out.ty
            right=b.and_(c,const(w-1,t)) if op.op in ('shl','lshr','ashr') else c
            v={'add':b.add,'sub':b.sub,'mul':b.mul,'and':b.and_,'or':b.or_,'xor':b.xor,'shl':b.shl,'lshr':b.lshr,'ashr':b.ashr}[op.op](a,right)
            define(op.out,v)
            for name,out in op.flags:
                if name=='zero':value=b.icmp_unsigned('==',v,const(0,t))
                elif name=='sign':value=nz(b.and_(v,const(1<<(w-1),t)))
                elif name=='carry':value=b.icmp_unsigned('<',v,a)
                elif name=='borrow':value=b.icmp_unsigned('<',a,c)
                elif name=='aux':value=nz(b.and_(b.xor(b.xor(a,c),v),const(16,t)))
                elif name=='overflow':
                    x=b.xor(a,c)
                    if op.op=='add':x=b.xor(x,const(s.mask(w),t))
                    value=nz(b.and_(b.and_(x,b.xor(a,v)),const(1<<(w-1),t)))
                elif name=='parity':
                    x=b.and_(v,const(255,t))
                    for shift in (4,2,1):x=b.xor(x,b.lshr(x,const(shift,t)))
                    value=b.icmp_unsigned('==',b.and_(x,const(1,t)),const(0,t))
                else:raise DBTUnsupported('unsupported ALU flag')
                define(out,value)
        elif type(op) is s.Cast:
            method={'trunc':b.trunc,'zext':b.zext,'sext':b.sext}[op.kind];define(op.out,method(atom(op.src),ty(op.out.ty)))
        elif type(op) is s.BoolNot:define(op.out,b.xor(atom(op.src),const(1,i1)))
        elif type(op) is s.Select:define(op.out,b.select(atom(op.cond),atom(op.yes),atom(op.no)))
        elif type(op) is s.Load:
            ok=b.call(fn.args[1],[atom(op.addr),const(op.out.ty//8,i32)])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
            v=get(state.mem_slot);define(op.out,v if op.out.ty==64 else b.trunc(v,ty(op.out.ty)))
        elif type(op) is s.CheckTarget:
            bad_target=fn.append_basic_block('checked_guest_target_mismatch')
            ir.IRBuilder(bad_target).ret(const(TARGETFAULT,i32))
            guard(b.icmp_unsigned('==',atom(op.src),const(op.expected)),bad_target)
        elif type(op) is s.FSLoad:
            if fsload_index is None:raise DBTUnsupported('virtual FS load without runtime mode')
            ok=b.call(fn.args[fsload_index],[const(op.disp&s.mask(64)),const(op.out.ty//8,i32)])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
            v=get(state.mem_slot);define(op.out,v if op.out.ty==64 else b.trunc(v,ty(op.out.ty)))
        elif type(op) is s.Store:
            ok=b.call(fn.args[2],[atom(op.addr),const(op.src.ty//8,i32),as64(atom(op.src))])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
        elif type(op) is s.Push64:
            sp=stack_pointer(op.stack_reg,True);new=b.sub(sp,const(8))
            ok=b.call(fn.args[2],[new,const(8,i32),atom(op.src)])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
            put(state.regs[op.stack_reg],new)
        elif type(op) is s.Pop64:
            sp=stack_pointer(op.stack_reg,False)
            ok=b.call(fn.args[1],[sp,const(8,i32)])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
            define(op.out,get(state.mem_slot));put(state.regs[op.stack_reg],b.add(sp,const(8)))
        elif type(op) is s.VReadReg:
            lo,hi,known=state.vector_slots[op.reg]
            guard(nz(get(known)),message=f'undefined guest vector register {op.reg}')
            vvalues[op.out.id]=bytes_vector(get(lo),get(hi))
        elif type(op) is s.VWriteReg:
            lo,hi,known=state.vector_slots[op.reg]
            if op.src is None:put(known,const(0))
            else:
                a,c=vector_words(vvalues[op.src.id])
                put(lo,a);put(hi,c);put(known,const(1))
        elif type(op) is s.VConst:vvalues[op.out.id]=ir.Constant(vty,list(op.data))
        elif type(op) is s.VMovD:vvalues[op.out.id]=bytes_vector(as64(atom(op.src)),const(0))
        elif type(op) is s.VXor:
            vvalues[op.out.id]=b.xor(vvalues[op.lhs.id],vvalues[op.rhs.id])
        elif type(op) is s.VAnd:
            vvalues[op.out.id]=b.and_(vvalues[op.lhs.id],vvalues[op.rhs.id])
        elif type(op) is s.VOr:
            vvalues[op.out.id]=b.or_(vvalues[op.lhs.id],vvalues[op.rhs.id])
        elif type(op) is s.VUnpackLo8:
            lanes=[j for k in range(8) for j in (k,16+k)]
            vvalues[op.out.id]=shuffle(vvalues[op.lhs.id],vvalues[op.rhs.id],lanes)
        elif type(op) in (s.VShuffleLo16,s.VShuffle32):
            width=2 if type(op) is s.VShuffleLo16 else 4
            lanes=[width*((op.imm8>>(2*k))&3)+j for k in range(4) for j in range(width)]
            if width==2:lanes.extend(range(8,16))
            a=vvalues[op.src.id];vvalues[op.out.id]=shuffle(a,a,lanes)
        elif type(op) is s.VLoad:
            ok=b.call(fn.args[3],[atom(op.addr),const(op.alignment,i32)])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
            lo,hi=state.vector_mem_slots
            vvalues[op.out.id]=bytes_vector(get(lo),get(hi))
        elif type(op) is s.VStore:
            lo,hi=vector_words(vvalues[op.src.id])
            ok=b.call(fn.args[4],[atom(op.addr),const(op.alignment,i32),lo,hi])
            guard(b.icmp_unsigned('==',ok,const(1,i32)),bad_mem)
        else:raise DBTUnsupported('unsupported native effect')
    t=block.terminator
    if type(t) is s.Goto:b.ret(const(indices[t.target],i32))
    elif type(t) is s.Branch:b.ret(b.select(atom(t.cond),const(indices[t.yes],i32),const(indices[t.no],i32)))
    elif type(t) is s.GuestTrap:b.ret(const(GUESTTRAP,i32))
    elif type(t) is s.UnimplementedTrap:b.ret(const(UNIMPL,i32))
    elif type(t) is s.Exit:put(state.exit_slot,b.and_(atom(t.status),const(255)));b.ret(const(EXIT,i32))
    elif type(t) is s.Syscall:
        for slot,a in zip(state.arg_slots,t.args):put(slot,atom(a))
        b.ret(const(SYSCALL_MARKERS[t.service],i32))
    elif type(t) in (s.Call,s.LinkCall):b.ret(const(CALL,i32))
    elif type(t) in (s.Ret,s.LinkRet):b.ret(const(RET,i32))
    else:raise DBTUnsupported('unsupported native terminator')
    module=llvm.parse_assembly(str(mod));module.verify()
    if emit_object:return tm.emit_object(module),triple
    callback_types=(LOAD_CB,STORE_CB,VLOAD_CB,VSTORE_CB) if state.vector_mode else (LOAD_CB,STORE_CB)
    if state.runtime_mode:callback_types+=(FSLOAD_CB,)
    sig=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.POINTER(ctypes.c_uint64),*callback_types)
    if shared is not None:
        addr=shared.add(module,symbol)
        return NativeBlock(shared.engine,module,sig(addr),owns_engine=False,named_faults=named_faults)
    engine=llvm.create_mcjit_compiler(llvm.parse_assembly(''),tm)
    try:
        engine.add_module(module);engine.finalize_object()
        addr=engine.get_function_address(symbol)
        if not addr:raise BackendUnavailable('LLVM did not produce callable block')
        return NativeBlock(engine,module,sig(addr),named_faults=named_faults)
    except BaseException:
        engine.close()
        raise

def execute(p:s.Program,*,max_steps:int=MAX_STEPS,output_limit:int=MAX_OUTPUT,timeout:float=30.0,stdin:bytes|None=None,shared_engine:bool=False,allow_vectors:bool=False,allow_linux_runtime:bool=False,verified_region_heads:tuple[s.Key,...]=())->DBTResult:
    admit(p,allow_vectors=allow_vectors,allow_linux_runtime=allow_linux_runtime)
    if type(shared_engine) is not bool:raise ValueError('invalid DBT engine mode')
    if type(verified_region_heads) is not tuple or len(verified_region_heads)>4 or any(type(k) is not s.Key for k in verified_region_heads) or len(set(verified_region_heads))!=len(verified_region_heads):raise ValueError('verified_region_heads must be up to four distinct original Keys')
    if verified_region_heads and (not shared_engine or allow_vectors or allow_linux_runtime or s.has_vector_ir(p) or p.linux_runtime):raise ValueError('verified regions require scalar shared-engine mode without Linux runtime')
    virtual_input=input_for_program(p,stdin)
    if type(max_steps) is not int or not 1<=max_steps<=MAX_STEPS:raise ValueError('invalid DBT step budget')
    if type(output_limit) is not int or not 0<=output_limit<=MAX_OUTPUT:raise ValueError('invalid DBT output budget')
    if not math.isfinite(timeout) or timeout<=0:raise ValueError('invalid DBT timeout')
    state=GuestState(p);blocks=tuple(sorted(p.blocks,key=lambda b:b.key));indices={b.key:i for i,b in enumerate(blocks)}
    cache={};hits=Counter();out=bytearray();err=bytearray();steps=0;deadline=time.monotonic()+timeout
    shared=None;regions=None
    def finish(status,fault=None):
        if fault:err.extend(('CHIMERA: '+fault+'\n').encode())
        return DBTResult(status,bytes(out),bytes(err),steps,fault,len(cache),tuple(sorted(hits.items())),state.memory_reads,state.memory_writes,*(regions.metrics() if regions is not None else (0,0,0,0,0)))
    try:
        if verified_region_heads:
            from .region_dbt import NativeRegionRuntime
            regions=NativeRegionRuntime(p,indices,verified_region_heads,min(deadline,time.monotonic()+min(5.0,timeout/4)))
        while True:
            if time.monotonic()>deadline:raise DBTFault('DBT timeout')
            if state.pc not in indices:raise DBTFault('guest PC outside admitted table')
            if regions is not None:
                committed=regions.try_dispatch(state,steps,hits,max_steps,deadline)
                if committed is not None:
                    steps,hits=committed
                    continue
            i=indices[state.pc];b=blocks[i];cost=1+len(b.effects)
            if cost>max_steps-steps:raise DBTFault('DBT step budget exceeded')
            if i not in cache:
                if shared_engine:
                    if shared is None:shared=SharedEngine()
                    cache[i]=_compile(b,state,indices,shared)
                else:cache[i]=_compile(b,state,indices)
            if time.monotonic()>deadline:raise DBTFault('DBT timeout during compilation')
            steps+=cost;hits[b.key.pc]+=1;state.memory_error=None;action=cache[i](state);t=b.terminator
            if state.memory_error is not None or action==MEMFAULT:raise DBTFault(state.memory_error or 'DBT checked memory fault')
            if action==FAULT:
                if state.vector_mode:
                    token=int(state.words[state.named_fault_slot]);messages=cache[i].named_faults
                    if 1<=token<=len(messages):raise DBTFault(messages[token-1])
                raise DBTFault('undefined architectural state')
            if action==TARGETFAULT and any(type(op) is s.CheckTarget for op in b.effects):raise DBTFault('guest indirect target mismatch')
            if action==STACKFAULT:raise DBTFault('synthetic stack bounds fault')
            if action==GUESTTRAP and type(t) is s.GuestTrap:raise DBTFault('guest HLT trap')
            if action==UNIMPL and type(t) is s.UnimplementedTrap:
                raise DBTUnimplemented(f'unimplemented {t.kind} at guest 0x{t.pc:x}: {t.text}')
            if action==EXIT and type(t) is s.Exit:return finish(int(state.words[state.exit_slot]))
            if type(t) is s.Syscall and action==SYSCALL_MARKERS[t.service]:
                args=tuple(int(state.words[i]) for i in state.arg_slots[:len(t.args)])
                if t.service=='arch_prctl':result=state.runtime.arch_prctl(*args,store_bytes=state.store_bytes)
                elif t.service=='set_tid_address':result=state.runtime.set_tid_address(*args)
                elif t.service=='mmap_anon':result=state.runtime.mmap_anon(*args)
                elif t.service=='read':result=virtual_input.read_into(*args,state.store_bytes)
                elif t.service=='poll_stdio':result=poll_stdio(state.memory,*args,read_bytes=state.read_memory,store_bytes=state.store_bytes)
                elif t.service=='open_denied':result=open_denied(*args)
                elif t.service=='ioctl_nontty':result=ioctl_nontty(*args)
                elif t.service=='writev_stdio':
                    result,data=writev_stdio(state.memory,*args,output_limit-len(out)-len(err),read_bytes=state.read_memory)
                    if result>=0:(out if args[0]==1 else err).extend(data)
                else:
                    fd,addr,count=args
                    if fd not in (1,2):raise DBTFault('only stdout/stderr supported by write shim')
                    if count>output_limit-len(out)-len(err):raise DBTFault('reference output budget exceeded' if p.linux_runtime else 'DBT output budget exceeded')
                    data=state.read_memory(addr,count);(out if fd==1 else err).extend(data);result=count
                state.set_reg(t.result_reg,result)
                for name,c in t.set_regs:state.set_reg(name,c.value)
                for name in t.undef_regs:state.words[state.known[name]]=0
                for name in t.undef_flags:state.words[state.flag_known[name]]=0
                state.pc=t.next;continue
            # Native markers authorize only the statically validated current term.
            # Guest stack contents are checked against the immutable continuation,
            # never interpreted as native addresses or unrestricted dispatch keys.
            if action==CALL and type(t) is s.Call:
                state.push64(t.stack_reg,t.return_pc);state.pc=t.target;continue
            if action==CALL and type(t) is s.LinkCall:
                state.set_reg(t.link_reg,t.return_pc);state.pc=t.target;continue
            if action==RET and type(t) is s.Ret:
                if state.peek64(t.stack_reg)!=t.expected:raise DBTFault('return continuation mismatch')
                state.advance64(t.stack_reg);state.pc=t.target;continue
            if action==RET and type(t) is s.LinkRet:
                if state.read_reg64(t.link_reg)!=t.expected:raise DBTFault('return continuation mismatch')
                state.pc=t.target;continue
            successor=(t.target,) if type(t) is s.Goto else (t.yes,t.no) if type(t) is s.Branch else ()
            if action>=len(blocks) or blocks[action].key not in successor:raise DBTFault('native block returned unapproved successor')
            state.pc=blocks[action].key
    except DBTUnimplemented as e:return finish(124,str(e))
    except DBTFault as e:return finish(125,str(e))
    finally:
        try:
            for native in cache.values():
                if isinstance(native,NativeBlock):native.close()
            cache.clear()
        finally:
            try:
                if shared is not None:shared.close()
            finally:
                try:
                    if regions is not None:regions.close()
                finally:state.close()
