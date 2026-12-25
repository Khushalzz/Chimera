"""Prove packed shift/mask implementation agrees with independent lane extraction."""
from dataclasses import dataclass
from ..vector128 import LANES,BITWISE

@dataclass(frozen=True)
class VectorProof:
    status:str
    op:str
    width:int
    reason:str=''
    counterexample:tuple[int,int]|None=None

def prove_binary(op,width,timeout_ms=5000):
    if type(width) is not int or type(timeout_ms) is not int or timeout_ms<=0 or (op in ('add','sub') and width not in LANES) or (op in BITWISE and width not in (*LANES,128)) or op not in ('add','sub',*BITWISE):
        return VectorProof('UNSUPPORTED',op,width,'unsupported vector operation/width/budget')
    try:import z3
    except ImportError:return VectorProof('UNSUPPORTED',op,width,'z3 unavailable')
    a,b=z3.BitVecs('vec_a vec_b',128);n=128//width;m=z3.BitVecVal((1<<width)-1,128)
    def apply(x,y):return {'add':lambda:x+y,'sub':lambda:x-y,'and':lambda:x&y,'or':lambda:x|y,'xor':lambda:x^y}[op]()
    packed=z3.BitVecVal(0,128)
    for i in range(n):
        offset=i*width;x=z3.LShR(a,offset)&m;y=z3.LShR(b,offset)&m
        packed=packed|((apply(x,y)&m)<<offset)
    # Alternative specification: arithmetic at native lane width; concatenate.
    pieces=[apply(z3.Extract((i+1)*width-1,i*width,a),z3.Extract((i+1)*width-1,i*width,b)) for i in reversed(range(n))]
    spec=pieces[0] if n==1 else z3.Concat(*pieces)
    solver=z3.Solver();solver.set(timeout=timeout_ms);solver.add(packed!=spec)
    status=solver.check()
    if status==z3.unsat:return VectorProof('PROVEN_EQUIVALENT',op,width)
    if status==z3.sat:
        model=solver.model();return VectorProof('COUNTEREXAMPLE',op,width,'different lane result',(model.eval(a,model_completion=True).as_long(),model.eval(b,model_completion=True).as_long()))
    return VectorProof('UNSUPPORTED',op,width,'solver did not resolve: '+solver.reason_unknown())
