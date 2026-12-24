"""Universal raw uint32+byte equivalence of table step and bit recurrence."""
from dataclasses import dataclass
from ..crc_contract import CRCContract,byte_table

@dataclass(frozen=True)
class CRCTableProof:
    status:str
    algorithm:str
    reason:str=''
    counterexample:tuple[int,int]|None=None

def prove_table_step(contract,timeout_ms=15000):
    """Only UNSAT of inequality counts as proof; no hardware semantics claimed."""
    if type(contract) is not CRCContract or type(timeout_ms) is not int or timeout_ms<=0:
        return CRCTableProof('UNSUPPORTED','unknown','invalid contract or solver budget')
    try:import z3
    except ImportError:return CRCTableProof('UNSUPPORTED',contract.algorithm,'z3 unavailable')
    state=z3.BitVec('crc_raw_state',32);byte=z3.BitVec('crc_byte',8)
    poly=z3.BitVecVal(contract.reflected_polynomial,32)
    # Reference: independently expressed individual conditional bit steps.
    ref=state^z3.ZeroExt(24,byte)
    for _ in range(8):
        shifted=z3.LShR(ref,1)
        ref=z3.If(z3.Extract(0,0,ref)==1,shifted^poly,shifted)
    # Candidate: use the actual independent GF(2)-basis table constants.
    index=z3.Extract(7,0,state)^byte
    values=byte_table(contract.reflected_polynomial)
    def choose(lo,hi,bit):
        if hi-lo==1:return z3.BitVecVal(values[lo],32)
        mid=(lo+hi)//2
        return z3.If(z3.Extract(bit,bit,index)==1,choose(mid,hi,bit-1),choose(lo,mid,bit-1))
    candidate=z3.LShR(state,8)^choose(0,256,7)
    solver=z3.Solver();solver.set(timeout=timeout_ms)
    solver.add(candidate!=ref)
    answer=solver.check()
    if answer==z3.unsat:return CRCTableProof('PROVEN_EQUIVALENT',contract.algorithm)
    if answer==z3.sat:
        model=solver.model()
        return CRCTableProof('COUNTEREXAMPLE',contract.algorithm,'different raw step',(model.eval(state,model_completion=True).as_long(),model.eval(byte,model_completion=True).as_long()))
    return CRCTableProof('UNSUPPORTED',contract.algorithm,'solver did not resolve: '+solver.reason_unknown())
