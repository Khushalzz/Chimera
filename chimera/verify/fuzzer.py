"""Deterministic differential tests for admitted straight-line IR, not proof."""
from random import Random
from time import monotonic
from dataclasses import dataclass
from ..ir.schema import *
from ..ir.reference import alu_flags
from .smt import check_contract,VerificationResult,COUNTEREXAMPLE,UNSUPPORTED
TESTED_NO_COUNTEREXAMPLE='TESTED_NO_COUNTEREXAMPLE'
@dataclass(frozen=True)
class BlockResult:
    registers:tuple
    flags:tuple
    fault:str|None=None
def evaluate_block(registers,block,input_regs,input_flags):
    widths={d.name:d.width for d in registers};rs={n:(0,0) for n in widths}
    rs.update({n:(v,k) for n,v,k in input_regs});fs={n:None for n in FLAGS};fs.update(dict(input_flags));vs={}
    def atom(a):return a.value if type(a) is Const else vs[a.id]
    def result(fault=None):return BlockResult(tuple((n,v&k,k) for n,(v,k) in rs.items()),tuple(fs.items()),fault)
    for e in block.effects:
        if type(e) is ReadReg:
            v,k=rs[e.reg];f=mask(e.out.ty)<<e.lsb
            if k&f!=f:return result('undefined guest register '+e.reg)
            vs[e.out.id]=(v>>e.lsb)&mask(e.out.ty)
        elif type(e) is WriteReg:
            w=e.src.ty;rw=widths[e.reg];v=int(atom(e.src))&mask(w);old,k=rs[e.reg]
            if e.policy in ('replace','zero_extend'):rs[e.reg]=(v,mask(rw))
            else:
                f=mask(w)<<e.lsb;rs[e.reg]=((old&~f)|(v<<e.lsb),k|f)
        elif type(e) is ReadFlag:
            v=fs[e.name]
            if v is None:return result('undefined architecture flag '+e.name)
            vs[e.out.id]=v
        elif type(e) is WriteFlag:fs[e.name]=None if e.src is None else atom(e.src)
        elif type(e) is Alu:
            v,fl=alu_flags(e.op,e.out.ty,atom(e.lhs),atom(e.rhs));vs[e.out.id]=v
            for name,dst in e.flags:vs[dst.id]=fl[name]
        elif type(e) is Cast:
            v=atom(e.src);w=e.src.ty
            if e.kind=='sext' and v&(1<<(w-1)):v-=1<<w
            vs[e.out.id]=v&mask(e.out.ty)
        elif type(e) is BoolNot:vs[e.out.id]=not atom(e.src)
        else:raise InvalidIR('unsupported block effect')
    return result()
def observable(out,regs,flags):
    if out.fault is not None:return ('fault',out.fault)
    return (tuple((n,v,k) for n,v,k in out.registers if n in regs),tuple((n,v) for n,v in out.flags if n in flags))
def _cases(widths,count,seed):
    rng=Random(seed)
    def edges(w):
        m=mask(w);h=1<<(w-1)
        return tuple(dict.fromkeys((0,1,2,7,8,15,16,127,128,h-1,h,h+1,m-1,m)))
    for i in range(count):
        rs=[]
        for j,(n,w) in enumerate(widths.items()):
            m=mask(w);es=edges(w)
            if i<256:v=es[(i//(len(es)**min(j,2)))%len(es)];k=m
            else:
                v=rng.choice(es) if rng.randrange(3)==0 else rng.getrandbits(w)
                mode=rng.randrange(10);k=m if mode<7 else (0 if mode==7 else rng.getrandbits(w))
            rs.append((n,v&m,k))
        fs=tuple((n,rng.choice((False,True)) if i<256 else rng.choice((False,True,None))) for n in FLAGS)
        yield tuple(rs),fs
def fuzz_equivalent(registers,before,after,*,live_regs=None,live_flags=None,cases=10000,seed=0,deadline=None):
    try:
        widths,rs,fs=check_contract(registers,before,after,live_regs,live_flags)
        if type(cases) is not int or cases<1:raise InvalidIR('invalid case count')
    except (InvalidIR,ValueError,TypeError,AttributeError) as exc:return VerificationResult(UNSUPPORTED,str(exc))
    for n,(r,f) in enumerate(_cases(widths,cases,seed),1):
        if deadline is not None and monotonic()>=deadline:return VerificationResult(UNSUPPORTED,'concrete check time budget exceeded')
        a=evaluate_block(registers,before,r,f);b=evaluate_block(registers,after,r,f)
        if observable(a,rs,fs)!=observable(b,rs,fs):return VerificationResult(COUNTEREXAMPLE,f'concrete case {n}/{cases}, seed={seed}',r,f)
    return VerificationResult(TESTED_NO_COUNTEREXAMPLE,f'{cases} concrete cases, seed={seed}; not a proof')
def replay_counterexample(registers,before,after,result):
    if result.status!=COUNTEREXAMPLE:raise ValueError('not a counterexample')
    return (evaluate_block(registers,before,result.input_regs,result.input_flags),evaluate_block(registers,after,result.input_regs,result.input_flags))
