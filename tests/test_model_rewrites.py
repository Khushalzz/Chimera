"""Executable candidate fixtures distilled from the free Qwen/Command A+ reviews."""
import unittest
from chimera.ir.schema import *
from chimera.verify.smt import verify_equivalent,PROVEN_EQUIVALENT,COUNTEREXAMPLE
from chimera.verify.fuzzer import fuzz_equivalent,TESTED_NO_COUNTEREXAMPLE,replay_counterexample
REGS=(RegDecl('a'),RegDecl('b'))
def block(*ops):return Block(Key(0),ops,Goto(Key(1)))
class ModelRewriteTests(unittest.TestCase):
    def gate(self,before,after,expected):
        try:import z3
        except ImportError:self.skipTest('z3 optional dependency')
        proof=verify_equivalent(REGS,before,after);test=fuzz_equivalent(REGS,before,after,cases=10000,seed=20261225)
        self.assertEqual(proof.status,expected)
        if expected==PROVEN_EQUIVALENT:self.assertEqual(test.status,TESTED_NO_COUNTEREXAMPLE)
        else:
            a,b=replay_counterexample(REGS,before,after,proof);self.assertNotEqual(a,b)
    def test_cancellation_preserve_reads(self):
        x,y,r,s=(Value(i,64) for i in range(4))
        reads=(ReadReg(x,'a'),ReadReg(y,'b'))
        before=block(*reads,Alu(r,'add',x,y),Alu(s,'sub',r,x),WriteReg('a',s))
        after=block(*reads,WriteReg('a',y))
        self.gate(before,after,PROVEN_EQUIVALENT)
    def test_identity_preserve_definedness(self):
        x=Value(0,64);r=Value(1,64)
        self.gate(block(ReadReg(x,'a'),Alu(r,'add',x,Const(0,64)),WriteReg('a',r)),
                  block(ReadReg(x,'a'),WriteReg('a',x)),PROVEN_EQUIVALENT)
        self.gate(block(ReadReg(x,'a'),Alu(r,'add',x,Const(0,64)),WriteReg('a',r)),block(),COUNTEREXAMPLE)
    def test_upper_bits_preserved_not_zeroed(self):
        self.gate(block(WriteReg('a',Const(0x42,8),'merge')),
                  block(WriteReg('a',Const(0x42,8),'zero_extend')),COUNTEREXAMPLE)
    def test_carry_polarity_must_not_be_dropped(self):
        x,y,r,c,v=(Value(0,64),Value(1,64),Value(2,64),Value(3,'bool'),Value(4,'bool'))
        ops=(ReadReg(x,'a'),ReadReg(y,'b'),Alu(r,'sub',x,y,(('borrow',c),)),WriteReg('a',r))
        self.gate(block(*ops,WriteFlag('CF',c)),block(*ops,BoolNot(v,c),WriteFlag('CF',v)),COUNTEREXAMPLE)
if __name__=='__main__':unittest.main()
