"""Standalone region dispatch contract; no native JIT installation."""
import unittest
from dataclasses import replace
import z3
from chimera.ir import schema as ir
from chimera.ir.regions import extract_regions,evaluate_sequence
from chimera.ir.region_dispatch import (Frame,Scratch,derive_no_fault_guard,prepare_region,
                                         ineligible_reason,try_reference_region,_commit_scratch)

REGS=(ir.RegDecl('rax'),ir.RegDecl('rbx'),ir.RegDecl('rsp'))
K0,K1,K2=ir.Key(0),ir.Key(1),ir.Key(2)
FULL=ir.mask(64)
def program(a,b):
    return ir.Program(REGS,(),(),(),None,K0,
        (ir.Block(K0,tuple(a),ir.Goto(K1)),ir.Block(K1,tuple(b),ir.Goto(K2)),ir.Block(K2,(),ir.Exit(ir.Const(0,64)))))
def identities():
    a,r=ir.Value(0,64),ir.Value(1,64)
    return program((ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(0,64)),ir.WriteReg('rax',r)),
                   (ir.ReadReg(a,'rax'),ir.Alu(r,'xor',a,ir.Const(0,64)),ir.WriteReg('rax',r)))
def frame(mask=FULL):
    return Frame(K0,(('rax',19,mask),('rbx',0,0),('rsp',0,0)),tuple((n,None) for n in ir.FLAGS),
                 steps=5,hot_counts=((0,2),(1,1)),memory_reads=7,memory_writes=4)

class TestRegionDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.program=identities()
        cls.plan=prepare_region(cls.program,K0)
        if cls.plan is None:raise AssertionError('expected a verified identity-region plan')

    def test_budget_and_exact_accounting(self):
        p=self.plan;f=frame()
        self.assertEqual(p.block_costs,(4,4));self.assertEqual(p.total_cost,8)
        rejected=try_reference_region(p,f,f.steps+p.total_cost-1)
        self.assertFalse(rejected.committed);self.assertIs(rejected.frame,f)
        r=try_reference_region(p,f,f.steps+p.total_cost)
        self.assertTrue(r.committed,r.reason)
        self.assertEqual(r.frame.steps,13)
        self.assertEqual(r.frame.hot_counts,((0,3),(1,2)))
        self.assertEqual(r.frame.pc,K2)
        self.assertEqual((r.frame.memory_reads,r.frame.memory_writes),(7,4))
        region,=extract_regions(self.program)
        expected=evaluate_sequence(REGS,region,f.registers,f.flags)
        self.assertEqual(r.frame.registers,expected.registers);self.assertEqual(r.frame.flags,expected.flags)
        self.assertEqual(f,frame())  # original untouched

    def test_undefined_entry_and_trace_force_baseline(self):
        p=self.plan
        for m in (0,255,FULL^1):
            f=frame(m);r=try_reference_region(p,f,100)
            self.assertFalse(r.committed);self.assertIs(r.frame,f)
            self.assertIn('undefined',r.reason)
        f=frame();self.assertIs(try_reference_region(p,f,100,tracing=True).frame,f)
        shifted=replace(f,pc=K1);self.assertIs(try_reference_region(p,shifted,100).frame,shifted)
        self.assertEqual(p.guard.required_regs,(('rax',FULL),))

    def test_merge_zero_extend_and_prior_defined_flags(self):
        a=ir.Value(0,64);f=ir.Value(1,'bool')
        merge=program((ir.WriteReg('rax',ir.Const(7,8),'merge'),ir.WriteFlag('CF',ir.Const(True,'bool'))),
                      (ir.ReadReg(a,'rax'),ir.ReadFlag(f,'CF')))
        r,=extract_regions(merge);g=derive_no_fault_guard(REGS,r)
        self.assertEqual(g.required_regs,(('rax',FULL^255),))
        self.assertEqual(g.required_flags,());self.assertFalse(g.impossible)
        zero=program((ir.WriteReg('rax',ir.Const(7,32),'zero_extend'),),
                     (ir.ReadReg(a,'rax'),ir.ReadFlag(f,'CF')))
        r,=extract_regions(zero);g=derive_no_fault_guard(REGS,r)
        self.assertEqual(g.required_regs,());self.assertEqual(g.required_flags,('CF',))

    def test_undefined_flag_after_write_rejects_plan(self):
        a=ir.Value(0,'bool')
        p=program((ir.WriteFlag('CF',None),),(ir.ReadFlag(a,'CF'),))
        r,=extract_regions(p);g=derive_no_fault_guard(REGS,r)
        self.assertTrue(g.impossible);self.assertIsNone(prepare_region(p,K0))
        # An initial flag guard never rescues an explicit undefined write.
        self.assertEqual(g.required_flags,())

    def test_external_predecessor_rejects_head(self):
        extra=ir.Block(ir.Key(9),(),ir.Goto(K1))
        p=replace(self.program,blocks=(*self.program.blocks,extra))
        self.assertIsNone(prepare_region(p,K0))

    def test_scratch_rejection_preserves_original_frame(self):
        p=self.plan;f=frame()
        scratch=Scratch(p.continuation,f.registers,f.flags)
        # Deliberately corrupt each independent commit condition.
        for bad in (replace(scratch,successor=K1),replace(scratch,fault='undefined state'),
                    replace(scratch,memory_reads=1),replace(scratch,memory_writes=1),
                    replace(scratch,nonarch_changed=True),replace(scratch,registers=()),
                    replace(scratch,flags=())):
            r=_commit_scratch(p,f,bad,100)
            self.assertFalse(r.committed,r.reason);self.assertIs(r.frame,f)
        wrong_plan=replace(p,candidate=replace(p.candidate,terminator=ir.Goto(K1)))
        self.assertIs(try_reference_region(wrong_plan,f,100).frame,f)
        self.assertIs(_commit_scratch(p,f,scratch,f.steps+p.total_cost-1).frame,f)

if __name__=='__main__':unittest.main()
