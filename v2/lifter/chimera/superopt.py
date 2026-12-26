"""Bounded local proposals, deterministic cache and concrete+SMT proof gate."""
from dataclasses import dataclass,replace,asdict,fields,is_dataclass
from hashlib import sha256
import argparse,json,os,sys,tempfile
from pathlib import Path
from .ir import schema as ir
from .ir.optimize import candidate_block,_map
from .verify.smt import check_contract,verify_equivalent,PROVEN_EQUIVALENT,UNSUPPORTED,VerificationResult
from .verify.fuzzer import fuzz_equivalent,TESTED_NO_COUNTEREXAMPLE

VERSION='superopt-v1-8282ad0'
CASES=10000
MAX_CACHE=4096
MAX_CACHE_BYTES=1024*1024

@dataclass(frozen=True)
class Proposal:
    rule:str
    block:ir.Block
@dataclass(frozen=True)
class Feedback:
    rule:str
    result:VerificationResult
@dataclass(frozen=True)
class Record:
    pc:int
    context:tuple[int,...]
    rule:str
    status:str
    reason:str
    source:str
    before_cost:int
    after_cost:int
@dataclass(frozen=True)
class SuperoptResult:
    program:ir.Program
    records:tuple[Record,...]

def cost(b):
    """Structural score only, not latency or machine instructions."""
    return len(b.effects)+sum(len(e.flags) for e in b.effects if type(e) is ir.Alu)

def _canonical(x):
    if is_dataclass(x):
        return {'type':type(x).__name__,'fields':[[f.name,_canonical(getattr(x,f.name))] for f in fields(x)]}
    if type(x) is tuple:return {'tuple':[_canonical(v) for v in x]}
    if type(x) in (int,bool,str) or x is None:return x
    raise ValueError('unsupported canonical cache-key field')

def digest(x):
    return sha256(json.dumps(_canonical(x),sort_keys=True,separators=(',',':')).encode('utf-8')).hexdigest()

def _identity_cse(b):
    seen={};aliases={};effects=[]
    def resolve(a):return aliases.get(a.id,a) if type(a) is ir.Value else a
    def is_const(a,v):return type(a) is ir.Const and a.value==v
    for e in b.effects:
        e=_map(e,resolve);answer=None
        if type(e) is ir.Alu and not e.flags:
            a,c=e.lhs,e.rhs;w=e.out.ty;m=ir.mask(w)
            if e.op in ('add','or','xor') and is_const(c,0):answer=a
            elif e.op in ('add','or','xor') and is_const(a,0):answer=c
            elif e.op=='sub' and is_const(c,0):answer=a
            elif e.op in ('sub','xor') and a==c:answer=ir.Const(0,w)
            elif e.op in ('and','or') and a==c:answer=a
            elif e.op in ('and','mul') and (is_const(a,0) or is_const(c,0)):answer=ir.Const(0,w)
            elif e.op=='and' and is_const(a,m):answer=c
            elif e.op=='and' and is_const(c,m):answer=a
            elif e.op=='mul' and is_const(a,1):answer=c
            elif e.op=='mul' and is_const(c,1):answer=a
            if answer is None:
                k=(e.op,w,a,c);answer=seen.get(k)
                if answer is None:seen[k]=e.out
        if answer is not None:aliases[e.out.id]=answer
        else:effects.append(e)
    return replace(b,effects=tuple(effects),terminator=_map(b.terminator,resolve))

class LocalRuleProvider:
    """Fixed local rules only; no model API, code transfer or execution."""
    def replay(self,b,rule):
        if rule=='fold':return Proposal(rule,candidate_block(b,ir.FLAGS))
        if rule=='fold-identity-cse':return Proposal(rule,_identity_cse(candidate_block(b,ir.FLAGS)))
        return None
    def propose(self,b,feedback=None):
        return self.replay(b,'fold-identity-cse' if feedback is None else 'fold')

def _sha(x):
    return type(x) is str and len(x)==64 and all(c in '0123456789abcdef' for c in x)

class Cache:
    def __init__(self,path):
        self.path=Path(path) if path is not None else None;self.entries={};self.original=None
        if self.path is None:return
        if self.path.is_symlink():raise ValueError('cache path must not be a symlink')
        if not self.path.exists():return
        if not self.path.is_file() or self.path.stat().st_size>MAX_CACHE_BYTES:raise ValueError('invalid or oversized superopt cache')
        self.original=self.path.read_bytes()
        try:data=json.loads(self.original.decode('utf-8'))
        except (ValueError,UnicodeError) as exc:raise ValueError('existing path is not a superopt cache') from exc
        if type(data) is not dict or set(data)!= {'version','entries'} or data['version']!=VERSION or type(data['entries']) is not dict or len(data['entries'])>MAX_CACHE:raise ValueError('existing path is not a compatible superopt cache')
        for k,v in data['entries'].items():
            if not _sha(k) or type(v) is not dict or set(v)!= {'rule','candidate'} or type(v['rule']) is not str or not 1<=len(v['rule'])<=64 or not _sha(v['candidate']):raise ValueError('invalid superopt cache entry')
            self.entries[k]=v
    def get(self,key):return self.entries.get(key)
    def put(self,key,p):
        self.entries[key]={'rule':p.rule,'candidate':digest(p.block)}
        if len(self.entries)>MAX_CACHE:self.entries=dict(sorted(self.entries.items())[:MAX_CACHE])
    def discard(self,key):self.entries.pop(key,None)
    def save(self):
        if self.path is None:return
        blob=(json.dumps({'version':VERSION,'entries':self.entries},sort_keys=True,separators=(',',':'))+'\n').encode()
        if len(blob)>MAX_CACHE_BYTES:raise ValueError('superopt cache size limit')
        if blob==self.original:return
        if not self.path.parent.is_dir():raise ValueError('cache parent directory missing')
        name=None
        try:
            with tempfile.NamedTemporaryFile(mode='wb',dir=self.path.parent,prefix='.superopt-',delete=False) as f:
                name=f.name;f.write(blob)
            if self.original is None:
                os.link(name,self.path) # exclusive; never overwrite a newly created file
            else:
                if self.path.is_symlink() or not self.path.is_file() or self.path.stat().st_size!=len(self.original) or self.path.read_bytes()!=self.original:raise ValueError('cache changed since read')
                os.replace(name,self.path)
        finally:
            if name is not None and os.path.exists(name):os.unlink(name)

def optimize_superopt(program,*,cache_path=None,provider=None,max_candidates=128,timeout_ms=5000):
    ir.validate(program)
    if type(max_candidates) is not int or not 0<=max_candidates<=256:raise ValueError('candidate limit must be 0..256')
    if type(timeout_ms) is not int or not 1<=timeout_ms<=30000:raise ValueError('solver timeout must be 1..30000 ms')
    if provider is None:provider=LocalRuleProvider()
    cache=Cache(cache_path);blocks=[];records=[];left=max_candidates
    for before in program.blocks:
        final=before
        if left<=0:blocks.append(final);continue
        try:check_contract(program.registers,before,before,None,None)
        except (ir.InvalidIR,ValueError,TypeError,AttributeError):blocks.append(final);continue
        key=digest((VERSION,program.registers,before));entry=cache.get(key);cached=None
        if entry is not None:
            try:
                cached=provider.replay(before,entry['rule'])
                if not isinstance(cached,Proposal) or digest(cached.block)!=entry['candidate']:cached=None
            except Exception:cached=None
            if cached is None:cache.discard(key)
        feedback=None
        for attempt in range(2):
            if left<=0:break
            source='cache' if attempt==0 and cached is not None else ('repair' if attempt else 'provider')
            try:p=cached if source=='cache' else provider.propose(before,feedback)
            except Exception as exc:
                records.append(Record(before.key.pc,before.key.context,'provider-error',UNSUPPORTED,str(exc),source,cost(before),cost(before)));break
            if p is None or (isinstance(p,Proposal) and p.block==before):break
            left-=1;old=cost(before);new=old;rule='invalid'
            try:
                if not isinstance(p,Proposal) or type(p.rule) is not str or not 1<=len(p.rule)<=64 or type(p.block) is not ir.Block:raise ValueError('invalid proposal')
                rule=p.rule
                if p.block.key!=before.key or p.block.terminator!=before.terminator:raise ValueError('candidate changes control')
                check_contract(program.registers,before,p.block,None,None)
                new=cost(p.block)
                if new>=old:raise ValueError('no structural improvement')
                f=fuzz_equivalent(program.registers,before,p.block,cases=CASES,seed=0)
                r=verify_equivalent(program.registers,before,p.block,timeout_ms=timeout_ms) if f.status==TESTED_NO_COUNTEREXAMPLE else f
            except Exception as exc:r=VerificationResult(UNSUPPORTED,str(exc))
            records.append(Record(before.key.pc,before.key.context,rule,r.status,r.reason,source,old,new))
            if r.status==PROVEN_EQUIVALENT:
                final=p.block;cache.put(key,p);break
            cache.discard(key);feedback=Feedback(rule,r)
        blocks.append(final)
    out=replace(program,blocks=tuple(blocks));ir.validate(out);cache.save()
    return SuperoptResult(out,tuple(records))

def main(argv=None):
    from .elf import load_supported_elf
    from .lift import lift_image
    from .c_lowerer import emit_c
    p=argparse.ArgumentParser(description='Proof-gated local superoptimization of a trusted freestanding ELF; never executes guest')
    p.add_argument('elf',type=Path);p.add_argument('--cache',type=Path,required=True);p.add_argument('--emit-c',type=Path);p.add_argument('--max-candidates',type=int,default=128)
    p.add_argument('--dynamic-calls',action='store_true',help='Opt-in checked bounded x86-64 recursive call/return dispatch')
    a=p.parse_args(argv)
    try:
        paths=[a.elf,a.cache]+([a.emit_c] if a.emit_c is not None else [])
        if len({x.resolve() for x in paths})!=len(paths) or any(x.exists() and y.exists() and x.samefile(y) for i,x in enumerate(paths) for y in paths[i+1:]):raise ValueError('ELF, cache and C output must differ')
        if a.emit_c is not None and a.emit_c.exists():raise ValueError('C output already exists')
        original=lift_image(load_supported_elf(a.elf),dynamic_calls=a.dynamic_calls);r=optimize_superopt(original,cache_path=a.cache,max_candidates=a.max_candidates)
        if a.emit_c is not None:
            with a.emit_c.open('x',encoding='utf-8') as f:f.write(emit_c(r.program))
        print(json.dumps({'provider':'local-rules','dynamic_calls':a.dynamic_calls,'fuzz_cases_per_valid_candidate':CASES,'static_cost_before':sum(cost(b) for b in original.blocks),'static_cost_after':sum(cost(b) for b in r.program.blocks),'records':[asdict(x) for x in r.records],'executed_guest':False},sort_keys=True,indent=2));return 0
    except (OSError,ValueError,RuntimeError) as exc:print('chimera: '+str(exc),file=sys.stderr);return 1
