"""Host-native LLVM JIT for internally validated pure integer Program objects."""
from __future__ import annotations
import ctypes,platform
from .ir import Program,Reg,Imm,mask,validate
class BackendUnavailable(RuntimeError):pass
def _backend():
    try:from llvmlite import binding as llvm,ir
    except ImportError as exc:raise BackendUnavailable('optional llvmlite backend unavailable') from exc
    if ctypes.sizeof(ctypes.c_void_p)!=8:raise BackendUnavailable('64-bit host required')
    try:
        llvm.initialize_native_target();llvm.initialize_native_asmprinter();llvm.check_jit_execution()
        triple=llvm.get_process_triple()
        host={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())
        if triple.split('-')[0]!=host or host not in ('x86_64','aarch64','riscv64'):raise BackendUnavailable('unsupported host/process triple')
        tm=llvm.Target.from_triple(triple).create_target_machine(opt=2)
    except (RuntimeError,OSError) as exc:raise BackendUnavailable(str(exc)) from exc
    return llvm,ir,tm,triple
def backend_status():
    try:return True,_backend()[3]
    except BackendUnavailable as exc:return False,str(exc)
class JitFunction:
    def __init__(self,engine,module,fn,arity,triple):
        self._engine,self._module,self._fn,self.arity,self.triple=engine,module,fn,arity,triple
    def __call__(self,*args):
        if len(args)!=self.arity:raise TypeError('argument count mismatch')
        if any(type(x) is not int for x in args):raise ValueError('arguments must be integers')
        return int(self._fn(*(x&mask(64) for x in args)))
def _module_for(p,llvm,ir,tm,triple):
    validate(p)
    u64=ir.IntType(64);mod=ir.Module(name='chimera_pure');mod.triple=triple;mod.data_layout=str(tm.target_data)
    fn=ir.Function(mod,ir.FunctionType(u64,[u64]*len(p.inputs)),name='chimera_eval')
    b=ir.IRBuilder(fn.append_basic_block('entry'));state=dict(zip(p.inputs,fn.args))
    def read(op):
        ty=ir.IntType(op.width)
        if type(op) is Imm:return ir.Constant(ty,op.value&mask(op.width))
        v=state[op.name];return b.trunc(v,ty) if op.width==32 else v
    for ins in p.instructions:
        args=[read(o) for o in ins.args];a=args[0];ty=a.type
        if ins.op=='mov':v=a
        elif ins.op=='not':v=b.xor(a,ir.Constant(ty,mask(ins.width)))
        elif ins.op=='neg':v=b.sub(ir.Constant(ty,0),a)
        else:
            c=args[1]
            if ins.op in ('shl','lshr','ashr'):c=b.and_(c,ir.Constant(ty,ins.width-1))
            v={'add':b.add,'sub':b.sub,'mul':b.mul,'and':b.and_,'or':b.or_,'xor':b.xor,'shl':b.shl,'lshr':b.lshr,'ashr':b.ashr}[ins.op](a,c)
        state[ins.dst]=b.zext(v,u64) if ins.width==32 else v
    out=read(p.result);b.ret(b.zext(out,u64) if p.result.width==32 else out)
    module=llvm.parse_assembly(str(mod));module.verify()
    return module
def compile_program(p:Program)->JitFunction:
    validate(p);llvm,ir,tm,triple=_backend()
    module=_module_for(p,llvm,ir,tm,triple)
    engine=llvm.create_mcjit_compiler(llvm.parse_assembly(''),tm);engine.add_module(module);engine.finalize_object()
    addr=engine.get_function_address('chimera_eval')
    if not addr:raise RuntimeError('LLVM did not produce callable code')
    signature=ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_uint64]*len(p.inputs)))
    return JitFunction(engine,module,signature(addr),len(p.inputs),triple)

def emit_object(p:Program,target:str)->bytes:
    """Generate a target ELF relocatable object, not a linked standalone app."""
    validate(p)
    if target not in ('x86_64','aarch64','riscv64'):raise ValueError('unsupported object target')
    try:
        from llvmlite import binding as llvm,ir
    except ImportError as exc:raise BackendUnavailable('optional llvmlite backend unavailable') from exc
    triple=f'{target}-unknown-linux-gnu'
    llvm.initialize_all_targets();llvm.initialize_all_asmprinters()
    try:
        tm=llvm.Target.from_triple(triple).create_target_machine(opt=2,features='+m,+a,+f,+d' if target=='riscv64' else '')
    except RuntimeError as exc:raise BackendUnavailable(str(exc)) from exc
    obj=tm.emit_object(_module_for(p,llvm,ir,tm,triple))
    expected={'x86_64':62,'aarch64':183,'riscv64':243}[target]
    import struct
    if obj[:7]!=b'\x7fELF\x02\x01\x01' or struct.unpack_from('<HH',obj,16)!=(1,expected):
        raise RuntimeError('LLVM object target or ELF type mismatch')
    return obj
