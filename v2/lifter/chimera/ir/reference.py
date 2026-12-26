"""Deterministic bounded reference interpreter for whole-guest IR."""
from __future__ import annotations
from dataclasses import dataclass
from .schema import *
from .flags import add_full,sub_full,logic_full
from ..elf import Segment,PF_R,PF_W
from ..memory import GuestMemory,MemoryFault
from ..virtual_linux_runtime import VirtualLinuxRuntime
from ..virtual_linux_stdio import poll_stdio,open_denied,ioctl_nontty,writev_stdio
from ..virtual_linux_files import VirtualFiles,stat_x86_64,read_cstr,iovecs,read_file,readv_scatter,MAX_IOVECS,MAX_READV,PATH_MAX
from ..virtual_stdin import input_for_program
class IRFault(ValueError):pass
class IRUnimplemented(IRFault):
    """An admitted-by-opt-in instruction or service was reached; distinct from guest faults."""
def f80_eval(op,args):
    """Evaluate an F80 effect through the pure-Python 80-bit module; returns unmasked outputs."""
    from . import f80
    pair=lambda i:f80.F80(args[i],args[i+1])
    if op in ('add','sub','mul','div'):
        r,exc=getattr(f80,'f80_'+op)(pair(0),pair(2),args[4]);return (r.se,r.m,exc)
    if op in ('sqrt','round_to_int'):
        r,exc=getattr(f80,'f80_'+op)(pair(0),args[2]);return (r.se,r.m,exc)
    if op in ('rem','rem1'):
        r,exc,cc=getattr(f80,'f80_'+op)(pair(0),pair(2));return (r.se,r.m,exc,cc)
    if op=='scale':
        r,exc=f80.f80_scale(pair(0),pair(2));return (r.se,r.m,exc)
    if op=='cmp':return (f80.f80_cmp(pair(0),pair(2)),)
    if op=='to_f32':
        bits,exc=f80.f80_to_f32(pair(0),args[2]);return (bits,exc)
    if op=='to_f64':
        bits,exc=f80.f80_to_f64(pair(0),args[2]);return (bits,exc)
    if op.startswith('to_i'):
        width={'to_i16':16,'to_i32':32,'to_i64':64}[op]
        value,exc=getattr(f80,'f80_'+op)(pair(0),args[2]);return (value&mask(width),exc)
    if op.startswith('from_i'):
        width={'from_i16':16,'from_i32':32,'from_i64':64}[op]
        # Atom values are unsigned bit patterns; the conversion source is signed.
        signed=args[0]-(1<<width) if args[0]>>(width-1) else args[0]
        r=getattr(f80,'f80_'+op)(signed);return (r.se,r.m)
    raise InvalidIR('unknown f80 operation')
@dataclass(frozen=True,slots=True)
class EvalResult:
    status:int
    stdout:bytes
    stderr:bytes
    steps:int
    fault:str|None=None
def alu_flags(op,width,lhs,rhs):
    if width not in WIDTHS or op not in ALU_FLAGS:raise InvalidIR('invalid ALU op/width')
    m=mask(width);a=lhs&m;b=rhs&m
    if op=='mul':return (a*b)&m,{}
    if op in ('shl','lshr','ashr'):
        if width not in (32,64):raise InvalidIR('unsupported shift width')
        n=b&(width-1);signed=a-(1<<width) if a&(1<<(width-1)) else a
        return ({'shl':lambda:a<<n,'lshr':lambda:a>>n,'ashr':lambda:signed>>n}[op]())&m,{}
    if op=='add':r,z,s,c,o,p,af=add_full(a,b,width)
    elif op=='sub':r,z,s,c,o,p,af=sub_full(a,b,width)
    else:r,z,s,c,o,p,af=logic_full({'and':a&b,'or':a|b,'xor':a^b}[op],width)
    flags={'zero':bool(z),'sign':bool(s),'parity':bool(p)}
    if op in ('add','sub'):flags.update({('carry' if op=='add' else 'borrow'):bool(c),'overflow':bool(o),'aux':bool(af)})
    return r,flags
def evaluate(p:Program,*,max_steps:int=1000000,output_limit:int=4*1024*1024,stdin:bytes|None=None,files:dict[bytes,bytes]|None=None)->EvalResult:
    validate(p)
    virtual_input=input_for_program(p,stdin)
    if type(max_steps) is not int or max_steps<1 or type(output_limit) is not int or output_limit<0:raise ValueError('invalid execution budget')
    widths={x.name:x.width for x in p.registers};regs={name:(0,0) for name in widths}
    for name,val,known in p.initial_regs:regs[name]=(val,known)
    flags={name:None for name in FLAGS};flags.update(dict(p.initial_flags))
    vectors={r.name:None for r in p.vector_registers};vectors.update(dict(p.initial_vectors))
    segs=list(p.segments);stack_defined=None
    if p.stack is not None:
        segs.append(Segment(p.stack.base,b'',p.stack.size,PF_R|PF_W));stack_defined=bytearray(p.stack.size)
    mem=GuestMemory(segs);blocks={b.key:b for b in p.blocks};out=bytearray();err=bytearray();steps=0;key=p.entry;temps={};vtemps={};shadow=[]
    if p.stack is not None and p.stack.initial:
        size=len(p.stack.initial);mem.write(p.stack.top-size,p.stack.initial)
        stack_defined[-size:]=b'\x01'*size
    runtime=VirtualLinuxRuntime(mem) if p.linux_runtime else None
    virtual_files=VirtualFiles(files,p.permitted_dirs)
    def read_reg(name,lsb,w):
        val,known=regs[name];field=mask(w)<<lsb
        if known&field!=field:raise IRFault(f'undefined guest register {name}')
        return (val>>lsb)&mask(w)
    def write_reg(name,value,w,policy='replace',lsb=0):
        value=int(value)&mask(w);full=mask(widths[name]);old,known=regs[name]
        if policy in ('replace','zero_extend'):regs[name]=(value,full)
        else:
            field=mask(w)<<lsb;regs[name]=((old&~field)|(value<<lsb),(known|field)&full)
    def atom(a):return a.value if type(a) is Const else temps[a.id]
    def vatom(v):return vtemps[v.id]
    def vector_address(a,alignment):
        addr=atom(a)
        if addr%alignment:raise IRFault(f'guest vector alignment fault at PC 0x{key.pc:x}')
        return addr
    def stack_offset(addr,size):
        s=p.stack
        return addr-s.base if s is not None and s.base<=addr<s.top and size<=s.top-addr else None
    def mem_read(addr,size):
        if size==0:return b''
        try:data=mem.read(addr,size)
        except MemoryFault as exc:raise IRFault(f'guest memory fault at PC 0x{key.pc:x}: {exc}') from exc
        i=stack_offset(addr,size)
        if i is not None and 0 in stack_defined[i:i+size]:raise IRFault('undefined synthetic stack read')
        return data
    def store_bytes(addr,data):
        mem.write(addr,data)
        i=stack_offset(addr,len(data))
        if i is not None:stack_defined[i:i+len(data)]=b'\x01'*len(data)
    def mem_store(addr,size,value):
        data=(int(value)&mask(size*8)).to_bytes(size,'little')
        try:store_bytes(addr,data)
        except MemoryFault as exc:raise IRFault(f'guest memory fault at PC 0x{key.pc:x}: {exc}') from exc
    def push(name,value):
        sp=read_reg(name,0,64);s=p.stack
        if s is None or not s.base+8<=sp<=s.top:raise IRFault('synthetic stack bounds fault')
        mem_store(sp-8,8,value);write_reg(name,sp-8,64)
    def peek(name):
        sp=read_reg(name,0,64);s=p.stack
        if s is None or not s.base<=sp<=s.top-8:raise IRFault('synthetic stack bounds fault')
        return int.from_bytes(mem_read(sp,8),'little')
    def advance(name):write_reg(name,read_reg(name,0,64)+8,64)
    def consume():
        nonlocal steps
        steps+=1
        if steps>max_steps:raise IRFault('reference execution budget exceeded')
    try:
        while True:
            consume();b=blocks[key];temps={};vtemps={}
            for op in b.effects:
                consume()
                if type(op) is ReadReg:temps[op.out.id]=read_reg(op.reg,op.lsb,op.out.ty)
                elif type(op) is WriteReg:write_reg(op.reg,atom(op.src),op.src.ty,op.policy,op.lsb)
                elif type(op) is ReadFlag:
                    v=flags[op.name]
                    if v is None:raise IRFault(f'undefined architecture flag {op.name}')
                    temps[op.out.id]=v
                elif type(op) is WriteFlag:flags[op.name]=None if op.src is None else atom(op.src)
                elif type(op) is WriteFlagSelect:
                    selected=op.yes if atom(op.cond) else op.no
                    flags[op.name]=None if selected is None else atom(selected)
                elif type(op) is MulHigh:temps[op.out.id]=(atom(op.lhs)*atom(op.rhs))>>op.out.ty
                elif type(op) is Div:
                    lhs,high,rhs=atom(op.lhs),atom(op.high),atom(op.rhs);w=op.out.ty;lo=mask(w)
                    lhs|=high<<w
                    if rhs==0:raise IRFault('guest divide error: zero divisor')
                    if op.signed:
                        a=lhs-(1<<(2*w)) if lhs&(1<<(2*w-1)) else lhs
                        d=rhs-(1<<w) if rhs&(1<<(w-1)) else rhs
                        if a==-(1<<(2*w-1)) and d==-1:raise IRFault('guest divide error: overflow')
                        q=abs(a)//abs(d)
                        if (a<0)!=(d<0):q=-q
                        if not -(1<<(w-1)) <= q < (1<<(w-1)):raise IRFault('guest divide error: quotient overflow')
                        r=a-q*d
                        value=r if op.remainder else q
                    else:
                        if lhs//rhs>lo:raise IRFault('guest divide error: quotient overflow')
                        value=lhs%rhs if op.remainder else lhs//rhs
                    temps[op.out.id]=value&lo
                elif type(op) is Alu:
                    val,fs=alu_flags(op.op,op.out.ty,atom(op.lhs),atom(op.rhs));temps[op.out.id]=val
                    for kind,dst in op.flags:temps[dst.id]=fs[kind]
                elif type(op) is Cast:
                    v=atom(op.src);old=op.src.ty
                    if op.kind=='sext' and v&(1<<(old-1)):v-=1<<old
                    temps[op.out.id]=v&mask(op.out.ty)
                elif type(op) is BoolNot:temps[op.out.id]=not atom(op.src)
                elif type(op) is Select:temps[op.out.id]=atom(op.yes) if atom(op.cond) else atom(op.no)
                elif type(op) is Load:temps[op.out.id]=int.from_bytes(mem_read(atom(op.addr),op.out.ty//8),'little')
                elif type(op) is CheckTarget:
                    if atom(op.src)!=op.expected:raise IRFault('guest indirect target mismatch')
                elif type(op) is FSLoad:
                    try:addr=runtime.fs_address(op.disp,op.out.ty//8)
                    except MemoryFault as exc:raise IRFault('invalid virtual FS read') from exc
                    temps[op.out.id]=int.from_bytes(mem_read(addr,op.out.ty//8),'little')
                elif type(op) is FSStore:
                    try:mem_store(runtime.fs_address(op.disp,op.src.ty//8,write=True),op.src.ty//8,atom(op.src))
                    except MemoryFault as exc:raise IRFault('invalid virtual FS write') from exc
                elif type(op) is Store:mem_store(atom(op.addr),op.src.ty//8,atom(op.src))
                elif type(op) is Push64:push(op.stack_reg,atom(op.src))
                elif type(op) is Pop64:temps[op.out.id]=peek(op.stack_reg);advance(op.stack_reg)
                elif type(op) is VReadReg:
                    data=vectors[op.reg]
                    if data is None:raise IRFault(f'undefined guest vector register {op.reg}')
                    vtemps[op.out.id]=data
                elif type(op) is VWriteReg:vectors[op.reg]=None if op.src is None else vatom(op.src)
                elif type(op) is VConst:vtemps[op.out.id]=op.data
                elif type(op) is VMovD:vtemps[op.out.id]=atom(op.src).to_bytes(16,'little')
                elif type(op) is VExtractD:temps[op.out.id]=int.from_bytes(vatom(op.src)[:op.out.ty//8],'little')
                elif type(op) is VMulUDQ:
                    a,c=vatom(op.lhs),vatom(op.rhs);data=bytearray(16)
                    for i in (0,8):
                        av=int.from_bytes(a[i:i+4],'little');cv=int.from_bytes(c[i:i+4],'little')
                        data[i:i+8]=((av*cv)&((1<<64)-1)).to_bytes(8,'little')
                    vtemps[op.out.id]=bytes(data)
                elif type(op) is VUnpackLo32:
                    a,c=vatom(op.lhs),vatom(op.rhs);vtemps[op.out.id]=a[:4]+c[:4]+a[4:8]+c[4:8]
                elif type(op) is VCmpGt32:
                    a,c=vatom(op.lhs),vatom(op.rhs);data=bytearray(16)
                    for i in range(4):
                        av=int.from_bytes(a[4*i:4*i+4],'little',signed=True);cv=int.from_bytes(c[4*i:4*i+4],'little',signed=True)
                        data[4*i:4*i+4]=(0xffffffff if av>cv else 0).to_bytes(4,'little')
                    vtemps[op.out.id]=bytes(data)
                elif type(op) is VPandN:
                    a,c=vatom(op.lhs),vatom(op.rhs);vtemps[op.out.id]=bytes((~x)&y for x,y in zip(a,c))
                elif type(op) is VXor:
                    vtemps[op.out.id]=bytes(a^b for a,b in zip(vatom(op.lhs),vatom(op.rhs)))
                elif type(op) is VAnd:
                    vtemps[op.out.id]=bytes(a&b for a,b in zip(vatom(op.lhs),vatom(op.rhs)))
                elif type(op) is VOr:
                    vtemps[op.out.id]=bytes(a|b for a,b in zip(vatom(op.lhs),vatom(op.rhs)))
                elif type(op) is VUnpackLo8:
                    a,c=vatom(op.lhs),vatom(op.rhs)
                    vtemps[op.out.id]=b''.join(a[i:i+1]+c[i:i+1] for i in range(8))
                elif type(op) is VShuffleLo16:
                    data=vatom(op.src)
                    lanes=[data[i:i+2] for i in range(0,8,2)]
                    vtemps[op.out.id]=b''.join(lanes[(op.imm8>>(2*i))&3] for i in range(4))+data[8:]
                elif type(op) is VShuffle32:
                    data=vatom(op.src)
                    lanes=[data[i:i+4] for i in range(0,16,4)]
                    vtemps[op.out.id]=b''.join(lanes[(op.imm8>>(2*i))&3] for i in range(4))
                elif type(op) is VLoad:vtemps[op.out.id]=mem_read(vector_address(op.addr,op.alignment),16)
                elif type(op) is VLoadQ:vtemps[op.out.id]=mem_read(atom(op.addr),8)+bytes(8)
                elif type(op) is VStoreQ:mem_store(atom(op.addr),8,int.from_bytes(vatom(op.src)[:8],'little'))
                elif type(op) is VStoreD:mem_store(atom(op.addr),4,int.from_bytes(vatom(op.src)[:4],'little'))
                elif type(op) is VStore:mem_store(vector_address(op.addr,op.alignment),16,int.from_bytes(vatom(op.src),'little'))
                elif type(op) is F80:
                    for v,x in zip(op.outs,f80_eval(op.op,[atom(a) for a in op.ins])):temps[v.id]=x&mask(v.ty)
                else:raise AssertionError('unknown effect')
            t=b.terminator
            if type(t) is Goto:key=t.target
            elif type(t) is Branch:key=t.yes if atom(t.cond) else t.no
            elif type(t) is Call:push(t.stack_reg,t.return_pc);key=t.target
            elif type(t) is Ret:
                if peek(t.stack_reg)!=t.expected:raise IRFault('return continuation mismatch')
                advance(t.stack_reg);key=t.target
            elif type(t) is LinkCall:write_reg(t.link_reg,t.return_pc,64);key=t.target
            elif type(t) is LinkRet:
                if read_reg(t.link_reg,0,64)!=t.expected:raise IRFault('return continuation mismatch')
                key=t.target
            elif type(t) is DynamicCall:
                if len(shadow)>=128:raise IRFault('dynamic call depth limit')
                push(t.stack_reg,t.continuation.pc);shadow.append((t.continuation,read_reg(t.stack_reg,0,64)));key=t.target
            elif type(t) is DynamicRet:
                if not shadow:raise IRFault('dynamic return without call')
                target,sp=shadow[-1]
                if target not in t.allowed or read_reg(t.stack_reg,0,64)!=sp or peek(t.stack_reg)!=target.pc:raise IRFault('dynamic return continuation mismatch')
                advance(t.stack_reg);shadow.pop();key=target
            elif type(t) is Exit:return EvalResult(atom(t.status)&255,bytes(out),bytes(err),steps)
            elif type(t) is GuestTrap:raise IRFault('guest HLT trap')
            elif type(t) is UnimplementedTrap:raise IRUnimplemented(f'unimplemented {t.kind} at guest 0x{t.pc:x}: {t.text}')
            elif type(t) is Syscall:
                args=tuple(map(atom,t.args))
                if t.service=='arch_prctl':result=runtime.arch_prctl(*args,store_bytes=store_bytes)
                elif t.service=='set_tid_address':result=runtime.set_tid_address(*args)
                elif t.service=='munmap':result=runtime.munmap(*args)
                elif t.service=='mmap_anon':result=runtime.mmap_anon(*args)
                elif t.service=='open_permitted':
                    try:path=read_cstr(mem_read,args[0],PATH_MAX);result=virtual_files.open_permitted(path,args[1]&0xffffffff,args[2])
                    except MemoryFault:result=-14
                elif t.service=='close':result=virtual_files.close(args[0])
                elif t.service=='fadvise_nop':result=0 if virtual_files.is_open(args[0]) else -9
                elif t.service=='lseek':result=virtual_files.lseek(args[0],args[1]-(1<<64) if args[1]>>63 else args[1],args[2])
                elif t.service=='fstat':
                    status=virtual_files.fstat(args[0])
                    if status is None:result=-9
                    else:
                        try:store_bytes(args[1],status);result=0
                        except MemoryFault:result=-14
                elif t.service=='readv':
                    fd,table,count=args
                    if not 0<=count<=MAX_IOVECS:result=-22
                    elif fd in (1,2) or not virtual_files.is_open(fd):result=-9
                    else:
                        try:
                            pairs,total=iovecs(mem,table,count,read_bytes=mem_read,writable=True)
                            payload=virtual_input.take(min(total,MAX_READV)) if fd==0 else virtual_files.read(fd,min(total,MAX_READV))
                            readv_scatter(pairs,payload,store_bytes);result=len(payload)
                        except MemoryFault:result=-14
                elif t.service=='read':
                    # fd 0 is the virtual stdin stream; opened files read at their own position.
                    if args[0]!=0 and virtual_files.is_open(args[0]):result=read_file(virtual_files,*args,store_bytes)
                    else:result=virtual_input.read_into(*args,store_bytes)
                elif t.service=='poll_stdio':result=poll_stdio(mem,*args,read_bytes=mem_read,store_bytes=store_bytes)
                elif t.service=='open_denied':result=open_denied(*args)
                elif t.service=='ioctl_nontty':result=ioctl_nontty(*args,is_open=virtual_files.is_open)
                elif t.service=='sched_getaffinity':
                    # One virtual CPU. Never expose the host scheduling mask.
                    pid,size,addr=args
                    if pid or size<8 or size%8:result=-22
                    elif addr>(1<<47)-8:result=-14
                    else:
                        try:store_bytes(addr,(1).to_bytes(8,'little'));result=8
                        except MemoryFault:result=-14
                elif t.service=='futex_wait_private':
                    addr,op,expected=args
                    if op!=128 or addr%4:raise IRFault('unsupported futex operation or alignment')
                    current=int.from_bytes(mem_read(addr,4),'little')
                    if current!=expected&0xffffffff:result=-11
                    else:raise IRFault('unsupported blocking futex wait in single-thread runtime')
                elif t.service=='writev_stdio':
                    result,data=writev_stdio(mem,*args,output_limit-len(out)-len(err),read_bytes=mem_read)
                    if result>=0:(out if args[0]==1 else err).extend(data)
                else:
                    fd,addr,count=args
                    if fd not in (1,2):raise IRFault('only stdout/stderr supported by write shim')
                    if count>output_limit-len(out)-len(err):raise IRFault('reference output budget exceeded')
                    data=mem_read(addr,count);(out if fd==1 else err).extend(data);result=count
                write_reg(t.result_reg,result,widths[t.result_reg])
                for name,c in t.set_regs:write_reg(name,c.value,widths[name])
                for name in t.undef_regs:regs[name]=(0,0)
                for name in t.undef_flags:flags[name]=None
                key=t.next
            else:raise AssertionError('unknown terminator')
    except IRUnimplemented as exc:
        message=str(exc);err.extend(('CHIMERA: '+message+'\n').encode());return EvalResult(124,bytes(out),bytes(err),steps,message)
    except IRFault as exc:
        message=str(exc);err.extend(('CHIMERA: '+message+'\n').encode());return EvalResult(125,bytes(out),bytes(err),steps,message)

ir_eval=evaluate
