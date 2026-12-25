import unittest
from chimera.ir.schema import *
from chimera.verify.smt import verify_equivalent,PROVEN_EQUIVALENT,COUNTEREXAMPLE,UNSUPPORTED
from chimera.verify.fuzzer import fuzz_equivalent,replay_counterexample,TESTED_NO_COUNTEREXAMPLE
REGS=(RegDecl('rax'),RegDecl('rbx'))
def block(*effects):return Block(Key(0),effects,Goto(Key(1)))
def add_block(flag='carry'):
    a,b,r,f=Value(0,64),Value(1,64),Value(2,64),Value(3,'bool')
    return block(ReadReg(a,'rax'),ReadReg(b,'rbx'),Alu(r,'add',a,b,((flag,f),)),WriteReg('rax',r),WriteFlag('CF',f))
class SMTTests(unittest.TestCase):
    def setUp(self):
        try:import z3
        except ImportError:self.skipTest('optional z3-solver not installed')
    def test_rewrite_dead_flags(self):
        a,b,r=Value(0,64),Value(1,64),Value(2,64)
        x=block(ReadReg(a,'rax'),ReadReg(b,'rbx'),Alu(r,'add',a,b),WriteReg('rax',r),WriteFlag('AF',None))
        y=block(ReadReg(a,'rax'),ReadReg(b,'rbx'),Alu(r,'add',b,a),WriteReg('rax',r))
        self.assertEqual(verify_equivalent(REGS,x,y).status,COUNTEREXAMPLE)
        self.assertEqual(verify_equivalent(REGS,x,y,live_flags=tuple(n for n in FLAGS if n!='AF')).status,PROVEN_EQUIVALENT)
    def test_carry_overflow(self):
        a,b=add_block('carry'),add_block('overflow');res=verify_equivalent(REGS,a,b);self.assertEqual(res.status,COUNTEREXAMPLE)
        x,y=replay_counterexample(REGS,a,b,res);self.assertIsNone(x.fault);self.assertIsNone(y.fault);self.assertNotEqual(dict(x.flags)['CF'],dict(y.flags)['CF'])
    def test_zero_extension(self):
        a=block(WriteReg('rax',Const(1,32),'zero_extend'));b=block(WriteReg('rax',Const(1,32),'merge'))
        res=verify_equivalent(REGS,a,b);self.assertEqual(res.status,COUNTEREXAMPLE)
        x,y=replay_counterexample(REGS,a,b,res);self.assertNotEqual(x.registers,y.registers)
    def test_fault_observable(self):
        a=block(ReadReg(Value(0,64),'rax'));b=block();r=verify_equivalent(REGS,a,b,live_regs=(),live_flags=())
        self.assertEqual(r.status,COUNTEREXAMPLE);x,y=replay_counterexample(REGS,a,b,r);self.assertTrue(x.fault);self.assertIsNone(y.fault)
class FuzzTests(unittest.TestCase):
    def test_10000_and_replay(self):
        a=add_block();r=fuzz_equivalent(REGS,a,a,cases=10000,seed=42);self.assertEqual(r.status,TESTED_NO_COUNTEREXAMPLE);self.assertIn('10000',r.reason)
        b=add_block('overflow');r=fuzz_equivalent(REGS,a,b,cases=10000,seed=42);self.assertEqual(r.status,COUNTEREXAMPLE)
        x,y=replay_counterexample(REGS,a,b,r);self.assertNotEqual(x,y)
    def test_unsupported(self):
        for a in (block(Load(Value(0,64),Const(0,64))),block(WriteReg('rax',Value(0,64))),Block(Key(0),(),Exit(Const(0,64)))):
            self.assertEqual(verify_equivalent(REGS,a,a).status,UNSUPPORTED);self.assertEqual(fuzz_equivalent(REGS,a,a).status,UNSUPPORTED)
if __name__=='__main__':unittest.main()
