"""Opt-in verified scalar region execution, with per-dispatch shadow checking.

No global code cache, no caller-supplied candidate, no automatic installation
outside one explicit DBT run. Separate engine isolates region compilation
failures from baseline. Wall-clock diagnostic parity is not promised.
"""
from collections import Counter
import time
from . import dbt
from .ir import schema as ir
from .ir.regions import extract_regions,evaluate_sequence
from .ir.region_dispatch import Frame,Scratch,prepare_region,ineligible_reason,_commit_scratch

class _ScratchState:
    """A native region gets only copied scalar words and denying callbacks."""
    vector_mode=False
    runtime_mode=False
    def __init__(self,state):
        self.words=type(state.words)(*state.words);self.called=False
        def load(_addr,_width):
            self.called=True;return 0
        def store(_addr,_width,_value):
            self.called=True;return 0
        self.load_cb=dbt.LOAD_CB(load);self.store_cb=dbt.STORE_CB(store)

def _architectural(state,words):
    regs=[];flags=[]
    for n,w in state.widths.items():
        v=int(words[state.regs[n]]);k=int(words[state.known[n]])
        m=ir.mask(w)
        if not 0<=v<=m or not 0<=k<=m:raise ValueError('invalid scalar scratch register')
        regs.append((n,v&k,k))
    for n in ir.FLAGS:
        v=int(words[state.flags[n]]);k=int(words[state.flag_known[n]])
        if k not in (0,1) or (k and v not in (0,1)):raise ValueError('invalid scalar scratch flag')
        flags.append((n,bool(v) if k else None))
    return tuple(regs),tuple(flags)

def _frame(state,steps,hits):
    regs,flags=_architectural(state,state.words)
    return Frame(state.pc,regs,flags,steps,tuple(sorted(hits.items())),state.memory_reads,state.memory_writes)

class NativeRegionRuntime:
    def __init__(self,program,indices,heads,proof_deadline):
        self.indices=indices;self.plans={};self.originals={};self.cache={}
        self.engine=None;self.compiled=0;self.hits=0;self.fallbacks=0;self.prepared=0;self.shadow_checks=0
        canonical={r.flattened.key:r for r in extract_regions(program)}
        for head in heads:
            if time.monotonic()>=proof_deadline:break
            if head not in canonical:continue
            plan=prepare_region(program,head,deadline=proof_deadline)
            if plan is None:continue
            self.plans[head]=plan;self.originals[head]=canonical[head];self.prepared+=1

    def metrics(self):
        return self.compiled,self.hits,self.fallbacks,self.prepared,self.shadow_checks

    def _reject(self,head,*,disable=False):
        self.fallbacks+=1
        if disable:
            self.plans.pop(head,None);self.originals.pop(head,None)
        return None

    def _close_engine(self):
        try:
            for native in self.cache.values():
                if isinstance(native,dbt.NativeBlock):native.close()
            self.cache.clear()
        finally:
            if self.engine is not None:
                engine,self.engine=self.engine,None
                engine.close()

    def close(self):
        self._close_engine();self.plans.clear();self.originals.clear()

    def try_dispatch(self,state,steps,hits,max_steps,deadline):
        head=state.pc;plan=self.plans.get(head)
        if plan is None:return None
        try:frame=_frame(state,steps,hits)
        except ValueError:return self._reject(head,disable=True)
        if ineligible_reason(plan,frame,max_steps) is not None:return self._reject(head)
        if time.monotonic()>deadline:raise dbt.DBTFault('DBT timeout')
        if head not in self.cache:
            try:
                if self.engine is None:self.engine=dbt.SharedEngine()
                self.cache[head]=dbt._compile(plan.candidate,state,self.indices,self.engine,region_symbol=True)
                self.compiled+=1
            except (ValueError,RuntimeError,OSError):
                # Never try to use a possibly half-finalized region engine again.
                self.close()
                return self._reject(head)
        if time.monotonic()>deadline:raise dbt.DBTFault('DBT timeout during region compilation')
        try:
            scratch=_ScratchState(state)
            action=self.cache[head](scratch)
            if scratch.called or action!=self.indices[plan.continuation]:return self._reject(head,disable=True)
            if tuple(scratch.words[state.exit_slot:])!=tuple(state.words[state.exit_slot:]):return self._reject(head,disable=True)
            r,f=_architectural(state,scratch.words)
            # Audit every native invocation against the original sequence.
            # This deliberately trades speed for direct defined-state evidence.
            self.shadow_checks+=1
            expected=evaluate_sequence(plan.registers,self.originals[head],frame.registers,frame.flags)
            if expected.fault is not None or (r,f)!=(expected.registers,expected.flags):return self._reject(head,disable=True)
            checked=_commit_scratch(plan,frame,Scratch(plan.continuation,r,f),max_steps)
            if not checked.committed:return self._reject(head,disable=True)
        except (ValueError,RuntimeError,OSError):
            return self._reject(head,disable=True)
        if time.monotonic()>deadline:raise dbt.DBTFault('DBT timeout during region execution')
        # Commit is the ONLY mutation of the live architectural state. No
        # fallback is possible after this point. Unknown raw bits have no guest
        # meaning; commit canonical defined values and their exact masks.
        result=checked.frame
        for n,v,k in result.registers:
            state.words[state.regs[n]]=v;state.words[state.known[n]]=k
        for n,v in result.flags:
            if v is not None:state.words[state.flags[n]]=int(v)
            state.words[state.flag_known[n]]=int(v is not None)
        state.pc=result.pc;state.memory_error=None;self.hits+=1
        return result.steps,Counter(dict(result.hot_counts))
