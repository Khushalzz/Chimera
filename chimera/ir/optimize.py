"""Proof-gated dead architectural flags and constant folding."""
from collections import deque
from dataclasses import dataclass,replace
from . import schema as ir
from .reference import alu_flags
KNOWN_EFFECTS=(ir.ReadReg,ir.WriteReg,ir.ReadFlag,ir.WriteFlag,ir.Alu,ir.Cast,ir.BoolNot,ir.Load,ir.Store,ir.Push64,ir.Pop64)
KNOWN_TERMS=(ir.Goto,ir.Branch,ir.Call,ir.Ret,ir.Syscall,ir.Exit)
FOLD_ALU={'add','sub','mul','and','or','xor'}
def successors(t):
    if type(t) in (ir.Goto,ir.Call,ir.Ret):return (t.target,)
    if type(t) is ir.Branch:return (t.yes,t.no)
    if type(t) is ir.Syscall:return (t.next,)
    return ()
def effects_live_after(b,live_out):
    live=set(live_out)
    if type(b.terminator) is ir.Syscall:live.difference_update(b.terminator.undef_flags)
    return live
@dataclass(frozen=True)
class FlagLiveness:
    live_in:dict
    live_out:dict
def flag_liveness(p,*,exit_live_flags=ir.FLAGS):
    ir.validate(p);exits=frozenset(exit_live_flags)
    if not exits<=set(ir.FLAGS):raise ValueError('unknown observable flag')
    blocks={b.key:b for b in p.blocks};pred={k:set() for k in blocks}
    for k,b in blocks.items():
        for nxt in successors(b.terminator):pred[nxt].add(k)
    lin={k:frozenset() for k in blocks};lout=lin.copy();q=deque(blocks);queued=set(blocks)
    while q:
        k=q.popleft();queued.remove(k);b=blocks[k];succ=successors(b.terminator)
        out=frozenset().union(*(lin[n] for n in succ)) if succ else (exits if type(b.terminator) is ir.Exit else frozenset(ir.FLAGS))
        lout[k]=out;live=effects_live_after(b,out)
        for op in reversed(b.effects):
            if type(op) not in KNOWN_EFFECTS:live.update(ir.FLAGS)
            elif type(op) is ir.WriteFlag:live.discard(op.name)
            elif type(op) is ir.ReadFlag:live.add(op.name)
        new=frozenset(live)
        if new!=lin[k]:
            lin[k]=new
            for pk in pred[k]:
                if pk not in queued:q.append(pk);queued.add(pk)
    return FlagLiveness(lin,lout)
def _map(op,resolve):
    t=type(op)
    if t is ir.WriteReg:return replace(op,src=resolve(op.src))
    if t is ir.WriteFlag:return op if op.src is None else replace(op,src=resolve(op.src))
    if t is ir.Alu:return replace(op,lhs=resolve(op.lhs),rhs=resolve(op.rhs))
    if t in (ir.Cast,ir.BoolNot,ir.Push64):return replace(op,src=resolve(op.src))
    if t is ir.Load:return replace(op,addr=resolve(op.addr))
    if t is ir.Store:return replace(op,addr=resolve(op.addr),src=resolve(op.src))
    if t is ir.Branch:return replace(op,cond=resolve(op.cond))
    if t is ir.Syscall:return replace(op,args=tuple(resolve(a) for a in op.args))
    if t is ir.Exit:return replace(op,status=resolve(op.status))
    return op
def candidate_block(b,live_out):
    if type(b.terminator) not in KNOWN_TERMS or any(type(op) not in KNOWN_EFFECTS or (type(op) is ir.Alu and op.op not in FOLD_ALU) for op in b.effects):return b
    live=effects_live_after(b,live_out);kept=[]
    for op in reversed(b.effects):
        if type(op) is ir.WriteFlag:
            if op.name not in live:continue
            live.discard(op.name)
        elif type(op) is ir.ReadFlag:live.add(op.name)
        kept.append(op)
    vals={};new=[]
    def resolve(a):return vals.get(a.id,a) if type(a) is ir.Value else a
    for op in reversed(kept):
        op=_map(op,resolve)
        if type(op) is ir.Alu and type(op.lhs) is ir.Const and type(op.rhs) is ir.Const:
            result,flags=alu_flags(op.op,op.out.ty,op.lhs.value,op.rhs.value);vals[op.out.id]=ir.Const(result,op.out.ty)
            for kind,v in op.flags:vals[v.id]=ir.Const(bool(flags[kind]),'bool')
            continue
        if type(op) is ir.Cast and type(op.src) is ir.Const:
            v=op.src.value
            if op.kind=='sext' and v&(1<<(op.src.ty-1)):v-=1<<op.src.ty
            vals[op.out.id]=ir.Const(v&ir.mask(op.out.ty),op.out.ty);continue
        if type(op) is ir.BoolNot and type(op.src) is ir.Const:
            vals[op.out.id]=ir.Const(not op.src.value,'bool');continue
        new.append(op)
    term=_map(b.terminator,resolve);used=set()
    def collect(a):
        if type(a) is ir.Value:used.add(a.id)
        return a
    for op in (*new,term):_map(op,collect)
    new=[replace(op,flags=tuple((k,v) for k,v in op.flags if v.id in used)) if type(op) is ir.Alu else op for op in new]
    return replace(b,effects=tuple(new),terminator=term)
@dataclass(frozen=True)
class ProofRecord:
    key:ir.Key
    status:str
    reason:str
    live_flags:tuple[str,...]
@dataclass(frozen=True)
class OptimizationResult:
    program:ir.Program
    records:tuple[ProofRecord,...]
def optimize_verified(p,verify_equivalent,*,exit_live_flags=ir.FLAGS,timeout_ms=5000,max_candidates=256):
    if type(max_candidates) is not int or max_candidates<0:raise ValueError('invalid verification budget')
    info=flag_liveness(p,exit_live_flags=exit_live_flags);blocks=[];records=[]
    for before in p.blocks:
        live=tuple(f for f in ir.FLAGS if f in info.live_out[before.key]);after=candidate_block(before,live)
        if after==before or len(records)>=max_candidates:blocks.append(before);continue
        if type(before.terminator) is not ir.Goto or before.terminator!=after.terminator:
            records.append(ProofRecord(before.key,'UNSUPPORTED','terminator outside verifier contract',live));blocks.append(before);continue
        try:
            result=verify_equivalent(p.registers,before,after,live_regs=None,live_flags=live,timeout_ms=timeout_ms)
            status,reason=result.status,str(result.reason)
        except Exception as exc:status,reason='UNSUPPORTED',str(exc)
        records.append(ProofRecord(before.key,status,reason,live));blocks.append(after if status=='PROVEN_EQUIVALENT' else before)
    out=replace(p,blocks=tuple(blocks));ir.validate(out);return OptimizationResult(out,tuple(records))
