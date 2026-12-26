import unittest
from types import SimpleNamespace
from chimera.ir import schema as ir
from chimera.ir.optimize import flag_liveness,candidate_block,optimize_verified
from chimera.ir.reference import ir_eval
from chimera.verify.smt import verify_equivalent
K=ir.Key;V=ir.Value;C=ir.Const;B=ir.Block
def make(blocks,initial_flags=()):
    return ir.Program((ir.RegDecl('a'),),(),initial_flags,(),None,blocks[0].key,tuple(blocks))
class TestFlagOptimization(unittest.TestCase):
    def test_loop(self):
        p=make([B(K(1),(ir.WriteFlag('CF',C(True,'bool')),),ir.Goto(K(2))),B(K(2),(),ir.Goto(K(3))),B(K(3),(ir.ReadFlag(V(0,'bool'),'CF'),),ir.Branch(V(0,'bool'),K(2),K(4))),B(K(4),(),ir.Exit(C(0,64)))])
        l=flag_liveness(p,exit_live_flags=());self.assertEqual(l.live_out[K(1)],frozenset({'CF'}));self.assertEqual(l.live_in[K(2)],frozenset({'CF'}))
    def test_live_and_real_proof(self):
        p=make([B(K(1),(ir.WriteFlag('CF',C(True,'bool')),ir.WriteFlag('ZF',C(False,'bool')),ir.WriteFlag('ZF',C(True,'bool'))),ir.Goto(K(2))),B(K(2),(ir.ReadFlag(V(0,'bool'),'ZF'),),ir.Branch(V(0,'bool'),K(3),K(4))),B(K(3),(),ir.Exit(C(42,64))),B(K(4),(),ir.Exit(C(99,64)))])
        l=flag_liveness(p,exit_live_flags=());self.assertEqual(candidate_block(p.blocks[0],l.live_out[K(1)]).effects,(ir.WriteFlag('ZF',C(True,'bool')),))
        try:import z3
        except ImportError:self.skipTest('z3 unavailable')
        result=optimize_verified(p,verify_equivalent,exit_live_flags=());self.assertEqual(result.records[0].status,'PROVEN_EQUIVALENT')
        self.assertEqual(ir_eval(p).status,ir_eval(result.program).status)
    def test_faulting_flag_read_retained(self):
        effects=(ir.WriteFlag('AF',None),ir.ReadFlag(V(0,'bool'),'AF'))
        p=make([B(K(1),effects,ir.Goto(K(2))),B(K(2),(),ir.Exit(C(0,64)))])
        self.assertEqual(candidate_block(p.blocks[0],()).effects,effects)
    def test_proof_gate(self):
        p=make([B(K(1),(ir.WriteFlag('CF',C(True,'bool')),),ir.Goto(K(2))),B(K(2),(),ir.Exit(C(0,64)))])
        self.assertEqual(candidate_block(p.blocks[0],flag_liveness(p).live_out[K(1)]),p.blocks[0])
        for status in ('COUNTEREXAMPLE','UNSUPPORTED','UNKNOWN'):
            result=optimize_verified(p,lambda *a,**k:SimpleNamespace(status=status,reason='test only'),exit_live_flags=())
            self.assertEqual(result.program,p)
    def test_constant_fold(self):
        effects=(ir.ReadReg(V(0,64),'a'),ir.Alu(V(1,8),'add',C(255,8),C(1,8),(('zero',V(2,'bool')),('carry',V(3,'bool')))),ir.Cast(V(4,64),V(1,8),'zext'),ir.BoolNot(V(5,'bool'),V(2,'bool')),ir.WriteReg('a',V(4,64)),ir.WriteFlag('ZF',V(5,'bool')))
        b=B(K(1),effects,ir.Goto(K(2)))
        self.assertEqual(candidate_block(b,('ZF',)).effects,(effects[0],ir.WriteReg('a',C(0,64)),ir.WriteFlag('ZF',C(False,'bool'))))
if __name__=='__main__':unittest.main()
