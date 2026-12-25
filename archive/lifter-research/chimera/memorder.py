"""Bounded sequential-consistency litmus oracle, not x86 TSO or ARM memory model.

All events retain per-thread program order. No fence removal/reordering pass.
Threaded binaries and real atomics remain unsupported by CHIMERA.
"""
from dataclasses import dataclass

@dataclass(frozen=True,slots=True)
class Store:
    address:str
    value:int
@dataclass(frozen=True,slots=True)
class Load:
    address:str
    dst:str
@dataclass(frozen=True,slots=True)
class Fence:
    kind:str='full'
@dataclass(frozen=True,slots=True)
class Trace:
    reads:tuple[tuple[tuple[str,int],...],...]
    memory:tuple[tuple[str,int],...]
    events:tuple[tuple[int,int,str],...]

FENCES=frozenset(('full','acquire','release','x86-mfence','x86-lfence','x86-sfence','arm-dmb-ish','arm-dmb-ishld','arm-dmb-ishst'))

def fence_marker(isa,mnemonic,operands=''):
    """Selected barrier markers only; no equivalence claim across ISAs."""
    op=(isa.lower(),mnemonic.lower(),operands.strip().lower())
    table={('x86_64','mfence',''):'x86-mfence',('x86_64','lfence',''):'x86-lfence',('x86_64','sfence',''):'x86-sfence',('aarch64','dmb','ish'):'arm-dmb-ish',('aarch64','dmb','ishld'):'arm-dmb-ishld',('aarch64','dmb','ishst'):'arm-dmb-ishst'}
    if op not in table:raise ValueError('unsupported barrier marker')
    return Fence(table[op])

def sc_traces(threads,initial,*,budget=100000):
    """Enumerate complete SC schedules of tiny abstract load/store/fence litmus.

    Initial locations fully defined; load destination unique in its thread.
    """
    if type(threads) is not tuple or not 1<=len(threads)<=3 or any(type(t) is not tuple for t in threads) or sum(map(len,threads))>10 or type(budget) is not int or not 1<=budget<=1000000:
        raise ValueError('litmus resource bounds exceeded')
    if type(initial) is not dict or not 1<=len(initial)<=8 or any(type(k) is not str or not k or type(v) is not int or not 0<=v<1<<64 for k,v in initial.items()):raise ValueError('invalid initial memory')
    for thread in threads:
        written=set()
        for op in thread:
            if type(op) is Fence:
                if type(op.kind) is not str or op.kind not in FENCES:raise ValueError('unsupported fence')
            elif type(op) is Store:
                if type(op.address) is not str or op.address not in initial or type(op.value) is not int or not 0<=op.value<1<<64:raise ValueError('invalid abstract store')
            elif type(op) is Load:
                if type(op.address) is not str or op.address not in initial or type(op.dst) is not str or not op.dst or op.dst in written:raise ValueError('invalid abstract load')
                written.add(op.dst)
            else:raise ValueError('unsupported memory operation')
    traces=[];visited=0
    def walk(pcs,memory,reads,events):
        nonlocal visited
        visited+=1
        if visited>budget:raise RuntimeError('litmus enumeration budget exceeded; no partial result')
        if all(pc==len(th) for pc,th in zip(pcs,threads)):
            traces.append(Trace(tuple(tuple(sorted(r.items())) for r in reads),tuple(sorted(memory.items())),events));return
        for tid,pc in enumerate(pcs):
            if pc==len(threads[tid]):continue
            op=threads[tid][pc];new_pcs=list(pcs);new_pcs[tid]+=1
            new_memory=memory.copy();new_reads=[r.copy() for r in reads]
            if type(op) is Store:new_memory[op.address]=op.value;kind='store'
            elif type(op) is Load:new_reads[tid][op.dst]=new_memory[op.address];kind='load'
            else:kind='fence:'+op.kind
            walk(tuple(new_pcs),new_memory,new_reads,events+((tid,pc,kind),))
    walk((0,)*len(threads),initial.copy(),[{} for _ in threads],())
    return tuple(traces)
