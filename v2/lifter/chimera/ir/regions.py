"""Standalone straight-line region extraction. Never rewrites a Program.

Regions exclude memory, stack, syscalls and control effects. Intermediate
architectural state is preserved, and original/flattened concrete comparison
includes exact defined masks and first fault. Block-count budgets and tracing
are not equivalent, so this module does not install flattened blocks.
"""
from dataclasses import dataclass,replace
from collections import deque
from time import monotonic
from . import schema as ir
from ..verify.smt import check_contract,verify_equivalent,VerificationResult,PROVEN_EQUIVALENT,UNSUPPORTED,COUNTEREXAMPLE
from ..verify.fuzzer import evaluate_block,_cases,fuzz_equivalent,TESTED_NO_COUNTEREXAMPLE

@dataclass(frozen=True)
class PureRegion:
    original:tuple[ir.Block,...]
    flattened:ir.Block

@dataclass(frozen=True)
class RegionCheck:
    passed:bool
    cases:int
    input_regs:tuple=()
    input_flags:tuple=()
    reason:str=''

@dataclass(frozen=True)
class RegionProposal:
    extraction:RegionCheck
    candidate:ir.Block|None
    verification:VerificationResult

def _successors(b):
    t=b.terminator
    if type(t) in (ir.Goto,ir.Ret,ir.LinkRet):return (t.target,)
    if type(t) is ir.Branch:return (t.yes,t.no)
    if type(t) in (ir.Call,ir.LinkCall):return (t.target,)
    if type(t) is ir.DynamicCall:return (t.target,t.continuation)
    if type(t) is ir.DynamicRet:return t.allowed
    if type(t) is ir.Syscall:return (t.next,)
    if type(t) in (ir.Exit,ir.GuestTrap,ir.UnimplementedTrap):return ()
    raise ir.InvalidIR('unknown control edge in region extraction')

def _boundary(b):
    """All explicit and latent call/return entry sites are protected."""
    t=b.terminator
    if type(t) in (ir.Call,ir.LinkCall):return (t.target,ir.Key(t.return_pc,b.key.context))
    if type(t) in (ir.Ret,ir.LinkRet):return (t.target,)
    if type(t) is ir.DynamicCall:return (t.target,t.continuation)
    if type(t) is ir.DynamicRet:return t.allowed
    if type(t) is ir.Syscall:return (t.next,)
    return ()

def _admitted(registers,b):
    try:check_contract(registers,b,b,None,None)
    except (ir.InvalidIR,ValueError,TypeError,AttributeError):return False
    return True

def flatten(registers,blocks):
    """Preserve effect order and alpha-rename each source block's local SSA."""
    blocks=tuple(blocks)
    if not 2<=len(blocks)<=32:raise ir.InvalidIR('region block count outside 2..32')
    keys={b.key for b in blocks}
    if len(keys)!=len(blocks):raise ir.InvalidIR('cycle in region')
    effects=[];next_id=0
    for i,b in enumerate(blocks):
        if not _admitted(registers,b):raise ir.InvalidIR('unsupported region block')
        if i+1<len(blocks) and b.terminator.target!=blocks[i+1].key:raise ir.InvalidIR('non-linear region')
        if i+1==len(blocks) and b.terminator.target in keys:raise ir.InvalidIR('region continuation cycles inside region')
        if b.key.context!=blocks[0].key.context:raise ir.InvalidIR('context change inside region')
        names={}
        def use(v):return names[v.id] if type(v) is ir.Value else v
        def define(v):
            nonlocal next_id
            new=ir.Value(next_id,v.ty);next_id+=1;names[v.id]=new;return new
        for e in b.effects:
            t=type(e)
            if t in (ir.ReadReg,ir.ReadFlag):new=replace(e,out=define(e.out))
            elif t is ir.WriteReg:new=replace(e,src=use(e.src))
            elif t is ir.WriteFlag:new=e if e.src is None else replace(e,src=use(e.src))
            elif t is ir.Alu:
                a,c=use(e.lhs),use(e.rhs)
                new=replace(e,lhs=a,rhs=c,out=define(e.out),flags=tuple((kind,define(v)) for kind,v in e.flags))
            elif t in (ir.Cast,ir.BoolNot):
                src=use(e.src);new=replace(e,src=src,out=define(e.out))
            else:raise ir.InvalidIR('unsupported region effect')
            effects.append(new)
    if len(effects)>ir.MAX_EFFECTS:raise ir.InvalidIR('region effect limit')
    flat=ir.Block(blocks[0].key,tuple(effects),blocks[-1].terminator)
    check_contract(registers,flat,flat,None,None)
    return flat

def extract_regions(program,*,max_blocks=16,max_effects=128,max_regions=128):
    """Return deterministic nonoverlapping, reachable, bounded Goto chains.

    Predecessors include ALL program blocks (even unreachable), dynamic
    continuations and return alternatives. Interior sites cannot have other
    predecessors or be entry/call/return/syscall continuation sites.
    """
    ir.validate(program)
    if type(max_blocks) is not int or not 2<=max_blocks<=32:raise ValueError('max_blocks must be 2..32')
    if type(max_effects) is not int or not 1<=max_effects<=ir.MAX_EFFECTS:raise ValueError('invalid max_effects')
    if type(max_regions) is not int or not 0<=max_regions<=1024:raise ValueError('invalid max_regions')
    by_key={b.key:b for b in program.blocks};pred={k:set() for k in by_key};protected={program.entry}
    for b in program.blocks:
        protected.update(_boundary(b))
        for nxt in _successors(b):pred[nxt].add(b.key)
    reachable=set();q=deque([program.entry])
    while q:
        k=q.popleft()
        if k in reachable:continue
        reachable.add(k);q.extend(n for n in _successors(by_key[k]) if n not in reachable)
    eligible={k for k in reachable if _admitted(program.registers,by_key[k])}
    consumed=set();regions=[]
    # Program order is deterministic; favor true chain heads before suffixes.
    heads=[k for k in sorted(eligible) if k in protected or len(pred[k])!=1 or next(iter(pred[k])) not in eligible]
    head_set=set(heads)
    for k in (*heads,*(x for x in sorted(eligible) if x not in head_set)):
        if len(regions)>=max_regions:break
        if k in consumed:continue
        chain=[];members=set();count=0
        while k in eligible and k not in consumed and k not in members and len(chain)<max_blocks:
            b=by_key[k]
            if count+len(b.effects)>max_effects:break
            chain.append(b);members.add(k);count+=len(b.effects)
            nxt=b.terminator.target
            if nxt in protected or pred[nxt]!={k}:break
            k=nxt
        if len(chain)<2 or chain[-1].terminator.target in members:continue
        original=tuple(chain);flat=flatten(program.registers,original)
        regions.append(PureRegion(original,flat));consumed.update(members)
    return tuple(regions)

def evaluate_sequence(registers,region,input_regs,input_flags):
    """Independent concrete block-by-block path; no implicit SSA sharing."""
    r=input_regs;f=input_flags
    for b in region.original:
        out=evaluate_block(registers,b,r,f)
        if out.fault is not None:return out
        r=out.registers;f=out.flags
    return out

def check_extraction(registers,region,*,cases=10000,seed=0,deadline=None):
    """Concrete evidence for alpha-renaming/extraction, NOT an SMT proof."""
    if type(cases) is not int or not 1<=cases<=10000:raise ValueError('cases must be 1..10000')
    if flatten(registers,region.original)!=region.flattened:raise ir.InvalidIR('flattened block differs from canonical extraction')
    widths={r.name:r.width for r in registers}
    for n,(r,f) in enumerate(_cases(widths,cases,seed),1):
        if deadline is not None and monotonic()>=deadline:return RegionCheck(False,n-1,reason='extraction time budget exceeded')
        original=evaluate_sequence(registers,region,r,f)
        flat=evaluate_block(registers,region.flattened,r,f)
        if original!=flat:return RegionCheck(False,n,r,f,'state or first fault mismatch')
    return RegionCheck(True,cases)

def forward_written_registers(registers,block):
    """Forward only exact slices proved defined by earlier explicit writes.

    The prior WriteReg stays in place. Merge invalidates every overlapping
    cached slice; replace/zero_extend invalidate the whole register. A
    zero_extend write caches only its explicitly supplied low slice, so this
    pass never synthesizes a wider read or infers high-byte knowledge.
    """
    from .optimize import _map
    check_contract(registers,block,block,None,None)
    written={};aliases={};effects=[]
    def resolve(a):return aliases.get(a.id,a) if type(a) is ir.Value else a
    for original in block.effects:
        e=_map(original,resolve)
        if type(e) is ir.ReadReg:
            key=(e.reg,e.lsb,e.out.ty)
            if key in written:
                aliases[e.out.id]=written[key]
                continue
        elif type(e) is ir.WriteReg:
            lo=e.lsb;hi=lo+e.src.ty
            for k in tuple(written):
                reg,start,width=k
                if reg==e.reg and (e.policy!='merge' or (start<hi and lo<start+width)):
                    del written[k]
            written[(e.reg,lo,e.src.ty)]=e.src
        effects.append(e)
    out=replace(block,effects=tuple(effects),terminator=_map(block.terminator,resolve))
    check_contract(registers,block,out,None,None)
    return out

def propose_region(registers,region,*,timeout_ms=5000,deadline=None):
    """Standalone candidate, never installed. Separate extraction and proof."""
    from ..superopt import LocalRuleProvider,cost
    extraction=check_extraction(registers,region,deadline=deadline)
    if not extraction.passed:
        status=UNSUPPORTED if extraction.reason=='extraction time budget exceeded' else COUNTEREXAMPLE
        return RegionProposal(extraction,None,VerificationResult(status,extraction.reason,extraction.input_regs,extraction.input_flags))
    before=region.flattened
    forwarded=forward_written_registers(registers,before)
    proposal=LocalRuleProvider().propose(forwarded)
    after=forwarded if proposal is None else proposal.block
    if after==before or cost(after)>=cost(before):
        return RegionProposal(extraction,None,VerificationResult(UNSUPPORTED,'no structural improvement'))
    fuzz=fuzz_equivalent(registers,before,after,cases=10000,seed=0,deadline=deadline)
    if deadline is not None:
        remaining=int((deadline-monotonic())*1000)
        if remaining<1:return RegionProposal(extraction,None,VerificationResult(UNSUPPORTED,'region proof time budget exceeded'))
        timeout_ms=min(timeout_ms,remaining)
    verdict=verify_equivalent(registers,before,after,timeout_ms=timeout_ms) if fuzz.status==TESTED_NO_COUNTEREXAMPLE else fuzz
    if deadline is not None and monotonic()>=deadline:return RegionProposal(extraction,None,VerificationResult(UNSUPPORTED,'region proof time budget exceeded'))
    return RegionProposal(extraction,after if verdict.status==PROVEN_EQUIVALENT else None,verdict)
