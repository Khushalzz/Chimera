"""Universal equivalence of non-memory, straight-line typed guest IR effects."""
from dataclasses import dataclass,replace
from ..ir.schema import *
PROVEN_EQUIVALENT='PROVEN_EQUIVALENT'
COUNTEREXAMPLE='COUNTEREXAMPLE'
UNSUPPORTED='UNSUPPORTED'
@dataclass(frozen=True)
class VerificationResult:
    status:str
    reason:str=''
    input_regs:tuple=()
    input_flags:tuple=()
PURE_EFFECTS=(ReadReg,WriteReg,ReadFlag,WriteFlag,Alu,Cast,BoolNot)
def check_contract(registers,before,after,live_regs,live_flags):
    if type(before) is not Block or type(after) is not Block:raise InvalidIR('expected two blocks')
    if type(before.terminator) is not Goto or type(after.terminator) is not Goto or before.terminator.target!=after.terminator.target:raise InvalidIR('only identical unconditional continuations admitted')
    for b in (before,after):
        if any(type(e) in VECTOR_EFFECTS for e in b.effects):raise InvalidIR('v128 effects outside scalar verifier contract')
        if any(type(e) not in PURE_EFFECTS for e in b.effects):raise InvalidIR('memory/stack/control effects unsupported')
        if any(type(e) is Alu and e.op not in ('add','sub','mul','and','or','xor') for e in b.effects):raise InvalidIR('ALU operation outside verifier scope')
        k=Key(0);probe=replace(b,key=k,terminator=Goto(k));validate(Program(registers,(),(),(),None,k,(probe,)))
    widths={d.name:d.width for d in registers}
    obs_r=tuple(widths) if live_regs is None else tuple(live_regs);obs_f=FLAGS if live_flags is None else tuple(live_flags)
    if len(set(obs_r))!=len(obs_r) or not set(obs_r)<=set(widths) or len(set(obs_f))!=len(obs_f) or not set(obs_f)<=set(FLAGS):raise InvalidIR('bad live set')
    return widths,obs_r,obs_f
def verify_equivalent(registers,before,after,*,live_regs=None,live_flags=None,timeout_ms=5000):
    try:
        import z3 as z
        widths,obs_r,obs_f=check_contract(registers,before,after,live_regs,live_flags)
        if type(timeout_ms) is not int or timeout_ms<1:raise InvalidIR('invalid solver timeout')
    except (ImportError,InvalidIR,TypeError,ValueError,AttributeError) as exc:return VerificationResult(UNSUPPORTED,str(exc))
    initial_r={n:(z.BitVec('reg_'+n,w),z.BitVec('mask_'+n,w)) for n,w in widths.items()}
    initial_f={n:(z.Bool('flag_'+n),z.Bool('known_'+n)) for n in FLAGS}
    fault_id={('reg',n):i+1 for i,n in enumerate(widths)}
    fault_id.update({('flag',n):len(widths)+i+1 for i,n in enumerate(FLAGS)})
    def bv(v,w):return z.BitVecVal(v,w)
    def symbolic(b):
        rs=initial_r.copy();fs=initial_f.copy();vs={};fault=z.IntVal(0)
        def atom(a):return (z.BoolVal(a.value) if a.ty=='bool' else bv(a.value,a.ty)) if type(a) is Const else vs[a.id]
        def fail_if(cond,kind,name):
            nonlocal fault
            fault=z.If(z.And(fault==0,cond),z.IntVal(fault_id[(kind,name)]),fault)
        def bit(v,i):return z.Extract(i,i,v)==bv(1,1)
        for e in b.effects:
            if type(e) is ReadReg:
                v,k=rs[e.reg];w=e.out.ty;hi=e.lsb+w-1
                fail_if(z.Extract(hi,e.lsb,k)!=bv(mask(w),w),'reg',e.reg);vs[e.out.id]=z.Extract(hi,e.lsb,v)
            elif type(e) is WriteReg:
                v=atom(e.src);w=e.src.ty;rw=widths[e.reg];old,known=rs[e.reg];vv=z.ZeroExt(rw-w,v) if rw>w else v
                if e.policy in ('replace','zero_extend'):rs[e.reg]=(vv,bv(mask(rw),rw))
                else:
                    f=bv(mask(w)<<e.lsb,rw);rs[e.reg]=((old&~f)|(vv<<e.lsb),known|f)
            elif type(e) is ReadFlag:
                v,k=fs[e.name];fail_if(z.Not(k),'flag',e.name);vs[e.out.id]=v
            elif type(e) is WriteFlag:fs[e.name]=(z.BoolVal(False),z.BoolVal(False)) if e.src is None else (atom(e.src),z.BoolVal(True))
            elif type(e) is Cast:
                v=atom(e.src);old=e.src.ty;new=e.out.ty
                vs[e.out.id]=z.Extract(new-1,0,v) if e.kind=='trunc' else (z.ZeroExt(new-old,v) if e.kind=='zext' else z.SignExt(new-old,v))
            elif type(e) is BoolNot:vs[e.out.id]=z.Not(atom(e.src))
            elif type(e) is Alu:
                a=atom(e.lhs);c=atom(e.rhs);w=e.out.ty
                r={'add':lambda:a+c,'sub':lambda:a-c,'mul':lambda:a*c,'and':lambda:a&c,'or':lambda:a|c,'xor':lambda:a^c}[e.op]();vs[e.out.id]=r
                parity=z.BoolVal(False)
                for i in range(8):parity=z.Xor(parity,bit(r,i))
                fl={'zero':r==bv(0,w),'sign':bit(r,w-1),'parity':z.Not(parity)}
                if e.op=='add':fl.update(carry=z.ULT(r,a),overflow=z.And(bit(a,w-1)==bit(c,w-1),bit(r,w-1)!=bit(a,w-1)),aux=bit(a^c^r,4))
                elif e.op=='sub':fl.update(borrow=z.ULT(a,c),overflow=z.And(bit(a,w-1)!=bit(c,w-1),bit(r,w-1)!=bit(a,w-1)),aux=bit(a^c^r,4))
                for name,v in e.flags:vs[v.id]=fl[name]
        return rs,fs,fault
    try:
        ar,af,ax=symbolic(before);br,bf,bx=symbolic(after);differences=[]
        for n in obs_r:
            a,ak=ar[n];b,bk=br[n];differences.extend((ak!=bk,(a&ak)!=(b&ak)))
        for n in obs_f:
            a,ak=af[n];b,bk=bf[n];differences.extend((ak!=bk,z.And(ak,bk,a!=b)))
        solver=z.Solver();solver.set(timeout=timeout_ms);solver.add(z.Or(ax!=bx,z.And(ax==0,bx==0,z.Or(*differences))))
        answer=solver.check()
        if answer==z.unsat:return VerificationResult(PROVEN_EQUIVALENT)
        if answer!=z.sat:return VerificationResult(UNSUPPORTED,'solver unknown: '+solver.reason_unknown())
        m=solver.model()
        def ev(x):return m.eval(x,model_completion=True)
        regs=tuple((n,ev(v).as_long(),ev(k).as_long()) for n,(v,k) in initial_r.items())
        flags=tuple((n,z.is_true(ev(v)) if z.is_true(ev(k)) else None) for n,(v,k) in initial_f.items())
        return VerificationResult(COUNTEREXAMPLE,'observable defined state or first fault differs',regs,flags)
    except z.Z3Exception as exc:return VerificationResult(UNSUPPORTED,str(exc))
