"""Bounded hot-region selection from an exact, owned DBT profile.

Profiles guide prioritization only. Candidate proofs are rederived locally;
nothing is installed or executed. Time is a cooperative deadline, not a
hard real-time guarantee; solver timeout is clamped to remaining wall time.
"""
from collections import Counter
from dataclasses import dataclass,fields,is_dataclass
from hashlib import sha256
import json,math
from time import monotonic
from . import schema as ir
from .regions import extract_regions
from .region_dispatch import prepare_region,RegionPlan
from ..dbt import DBTResult,MAX_STEPS
from ..superopt import cost
from ..verify.smt import PROVEN_EQUIVALENT,UNSUPPORTED

@dataclass(frozen=True)
class OwnedHotProfile:
    program_digest:str
    steps:int
    hot_counts:tuple[tuple[int,int],...]
    complete:bool

@dataclass(frozen=True)
class SelectionRecord:
    head:ir.Key
    visits:int
    status:str
    reason:str
    score_before:int
    score_after:int
    reserved_work_steps:int=0

@dataclass(frozen=True)
class Selection:
    records:tuple[SelectionRecord,...]
    plans:tuple[RegionPlan,...]
    reason:str
    candidates_attempted:int=0
    reserved_work_steps:int=0

def _canonical(x):
    if is_dataclass(x):
        return {'type':type(x).__name__,'fields':[[f.name,_canonical(getattr(x,f.name))] for f in fields(x)]}
    if type(x) is tuple:return {'tuple':[_canonical(v) for v in x]}
    if type(x) is bytes:return {'bytes_length':len(x),'sha256':sha256(x).hexdigest()}
    if type(x) in (int,bool,str) or x is None:return x
    raise ir.InvalidIR('unsupported program identity field')

def program_digest(program):
    """Exact canonical IR/state/mappings identity, including initial bytes."""
    ir.validate(program)
    payload=json.dumps(_canonical(program),sort_keys=True,separators=(',',':'))
    return sha256(payload.encode('utf-8')).hexdigest()

def capture_owned_profile(program,result,*,expected_digest):
    """Bind the direct DBTResult to the pre-run Program digest.

    Trusted owner-side code must pass the result of executing that exact
    Program; this is not a cryptographic attestation of external JSON.
    A failed run is recorded incomplete and cannot steer selection.
    """
    digest=program_digest(program)
    if digest!=expected_digest or type(result) is not DBTResult:raise ValueError('profile capture requires exact pre-run Program and direct DBTResult')
    return OwnedHotProfile(digest,result.steps,result.hot_counts,result.fault is None)

def _validate_profile(program,profile,max_profile_steps):
    if type(profile) is not OwnedHotProfile:return 'missing or unrecognized owned profile'
    if profile.program_digest!=program_digest(program):return 'program identity mismatch'
    if profile.complete is not True:return 'profile run incomplete or faulted'
    if type(profile.steps) is not int or not 1<=profile.steps<=min(MAX_STEPS,max_profile_steps):return 'profile step budget invalid or exceeded'
    if type(profile.hot_counts) is not tuple:return 'malformed hot counts'
    costs={}
    for b in program.blocks:costs.setdefault(b.key.pc,[]).append(1+len(b.effects))
    if not 1<=len(profile.hot_counts)<=len(costs):return 'missing or oversized hot counts'
    low=high=0;seen=set()
    for item in profile.hot_counts:
        if type(item) is not tuple or len(item)!=2:return 'malformed PC count'
        pc,n=item
        if type(pc) is not int or pc not in costs or pc in seen or type(n) is not int or n<=0 or n>profile.steps:return 'unknown/duplicate PC or invalid visit count'
        seen.add(pc);low+=n*min(costs[pc]);high+=n*max(costs[pc])
    # Complete DBT counts charge exactly one original block reservation per visit.
    if not low<=profile.steps<=high:return 'profile steps inconsistent with hot counts'
    return None

def select_hot_regions(program,profile,*,max_candidates=8,max_seconds=30.0,
                       max_work_steps=20_000_000,max_profile_steps=MAX_STEPS,
                       timeout_ms=5000):
    """Rank by observed minimum unambiguous PC visits, then canonical Key.

    Work-step budget is a conservative reservation for both 10k-case
    extraction and 10k-case candidate checks; SMT has its own timeout.
    It is not a measured executed-instruction count.
    """
    if type(max_candidates) is not int or not 0<=max_candidates<=32:raise ValueError('max_candidates must be 0..32')
    if type(max_seconds) not in (int,float) or not math.isfinite(max_seconds) or not 0<max_seconds<=120:raise ValueError('max_seconds must be 0..120')
    if type(max_work_steps) is not int or not 0<=max_work_steps<=100_000_000:raise ValueError('invalid reference work-step cap')
    if type(max_profile_steps) is not int or not 1<=max_profile_steps<=MAX_STEPS:raise ValueError('invalid profile step cap')
    if type(timeout_ms) is not int or not 1<=timeout_ms<=30000:raise ValueError('invalid proof timeout')
    deadline=monotonic()+max_seconds
    reason=_validate_profile(program,profile,max_profile_steps)
    if reason:return Selection((),(),reason)
    counts=dict(profile.hot_counts);multiplicity=Counter(b.key.pc for b in program.blocks)
    ranked=[];records=[];plans=[];attempted=reserved=0
    for region in extract_regions(program):
        head=region.flattened.key;score=cost(region.flattened)
        pcs=tuple(b.key.pc for b in region.original)
        if any(multiplicity[p]!=1 for p in pcs):
            records.append(SelectionRecord(head,0,'SKIPPED','ambiguous context-shared PC counts',score,score));continue
        visits=min(counts.get(pc,0) for pc in pcs)
        if visits<=0:
            records.append(SelectionRecord(head,0,'SKIPPED','no complete observed region visits',score,score));continue
        ranked.append((visits,head,region))
    for visits,head,region in sorted(ranked,key=lambda x:(-x[0],x[1])):
        score=cost(region.flattened)
        # Both original and candidate are bounded by original cost for each
        # differential pair. Original block entries add at most len(original).
        work=4*10_000*(score+len(region.original))
        if attempted>=max_candidates:why='candidate budget exhausted'
        elif monotonic()>=deadline:why='selection time budget exhausted'
        elif reserved+work>max_work_steps:why='reference work-step budget exhausted'
        else:why=None
        if why:
            records.append(SelectionRecord(head,visits,'SKIPPED',why,score,score));continue
        attempted+=1;reserved+=work
        prepared=prepare_region(program,head,timeout_ms=timeout_ms,deadline=deadline,details=True)
        plan=prepared.plan;status=prepared.status;why=prepared.reason
        if monotonic()>=deadline:
            plan=None;status=UNSUPPORTED;why='selection time budget exhausted'
        after=score
        if plan is not None and status==PROVEN_EQUIVALENT:
            after=cost(plan.candidate);plans.append(plan)
        elif why=='no structural improvement':status='NO_OPTIMIZATION'
        records.append(SelectionRecord(head,visits,status,why,score,after,work))
    # Ranked candidates first; unvisited and ambiguous entries nevertheless
    # remain visible as explicit no-optimization decisions.
    records.sort(key=lambda x:(-x.visits,x.head))
    reason='complete bounded selection' if records else 'no canonical extractable regions'
    return Selection(tuple(records),tuple(plans),reason,attempted,reserved)
