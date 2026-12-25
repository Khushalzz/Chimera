"""Owned fixture runner and deterministic selector checks."""
import unittest
from unittest.mock import patch
from dataclasses import replace
import z3
from chimera.ir import schema as ir
from chimera.dbt import execute
from chimera.ir.hot_regions import program_digest,capture_owned_profile,select_hot_regions
from chimera.verify.smt import PROVEN_EQUIVALENT

REGS=(ir.RegDecl('rax'),ir.RegDecl('rcx'))
K=tuple(ir.Key(i) for i in range(7))
FULL=ir.mask(64)

def fixture():
    a,r=ir.Value(0,64),ir.Value(1,64)
    def identity(k,nextk):
        return ir.Block(k,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(0,64)),ir.WriteReg('rax',r)),ir.Goto(nextk))
    flag=ir.Value(2,'bool')
    loop=ir.Block(K[5],(ir.ReadReg(a,'rcx'),ir.Alu(r,'sub',a,ir.Const(1,64),(('zero',flag),)),ir.WriteReg('rcx',r)),ir.Branch(flag,K[6],K[3]))
    return ir.Program(REGS,(('rax',42,FULL),('rcx',5,FULL)),(),(),None,K[0],
        (identity(K[0],K[1]),identity(K[1],K[2]),ir.Block(K[2],(),ir.Branch(ir.Const(True,'bool'),K[3],K[6])),
         identity(K[3],K[4]),identity(K[4],K[5]),loop,ir.Block(K[6],(),ir.Exit(ir.Const(42,64)))))

def owned_profile(p):
    token=program_digest(p)
    result=execute(p,shared_engine=True)
    if result.fault is not None or result.status!=42:raise AssertionError(result)
    return capture_owned_profile(p,result,expected_digest=token),result

class TestHotRegions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.program=fixture();cls.profile,cls.result=owned_profile(cls.program)

    def test_rank_and_proof_only(self):
        p=self.program;profile=self.profile
        selected=select_hot_regions(p,profile,max_candidates=1)
        self.assertEqual([r.head for r in selected.records],[K[3],K[0]])
        self.assertEqual([r.visits for r in selected.records],[5,1])
        first,second=selected.records
        self.assertEqual(first.status,PROVEN_EQUIVALENT);self.assertLess(first.score_after,first.score_before)
        self.assertEqual(second.status,'SKIPPED');self.assertIn('candidate budget',second.reason)
        self.assertEqual(len(selected.plans),1);self.assertEqual(selected.plans[0].head,K[3])
        self.assertEqual(selected.candidates_attempted,1)
        self.assertEqual(p,fixture()) # No installation or execution by selector.

    def test_repeat_and_step_budget(self):
        p=self.program;profile=self.profile
        a=select_hot_regions(p,profile,max_candidates=1);b=select_hot_regions(p,profile,max_candidates=1)
        self.assertEqual(a,b)
        r=select_hot_regions(p,profile,max_work_steps=0)
        self.assertEqual(r.candidates_attempted,0);self.assertEqual(r.reserved_work_steps,0);self.assertFalse(r.plans)
        self.assertTrue(all('work-step budget' in x.reason for x in r.records))
        r=select_hot_regions(p,profile,max_profile_steps=1)
        self.assertFalse(r.records);self.assertIn('step budget',r.reason)
        with patch('chimera.ir.hot_regions.monotonic',side_effect=[0,100,100]):
            r=select_hot_regions(p,profile,max_seconds=1)
        self.assertFalse(r.plans);self.assertTrue(all('time budget' in x.reason for x in r.records))

    def test_reject_unknown_mismatched_and_partial_profiles(self):
        p=self.program;profile=self.profile
        changed=replace(p,initial_regs=(('rax',41,FULL),('rcx',5,FULL)))
        self.assertNotEqual(program_digest(p),program_digest(changed))
        self.assertIn('identity mismatch',select_hot_regions(changed,profile).reason)
        for bad in (None,{},replace(profile,hot_counts=((999,1),)),
                    replace(profile,hot_counts=profile.hot_counts[:1]),
                    replace(profile,hot_counts=(*profile.hot_counts,profile.hot_counts[0])),
                    replace(profile,complete=False)):
            r=select_hot_regions(p,bad);self.assertFalse(r.plans);self.assertFalse(r.records)
        with self.assertRaises(ValueError):
            capture_owned_profile(changed,self.result,expected_digest=profile.program_digest)

    def test_context_ambiguous_pc_is_not_ranked(self):
        p=self.program
        # Extra inaccessible context shares guest PC 3: PC-only data cannot attribute visits.
        extra=ir.Block(ir.Key(3,(99,)),(),ir.Exit(ir.Const(0,64)))
        q=replace(p,blocks=(*p.blocks,extra));profile,_=owned_profile(q)
        r=select_hot_regions(q,profile)
        rec=next(x for x in r.records if x.head==K[3])
        self.assertEqual(rec.status,'SKIPPED');self.assertIn('ambiguous',rec.reason)
        self.assertTrue(all(plan.head!=K[3] for plan in r.plans))

    def test_no_improvement_is_reported(self):
        p=ir.Program(REGS,(),(),(),None,K[0],
            (ir.Block(K[0],(),ir.Goto(K[1])),ir.Block(K[1],(),ir.Goto(K[2])),ir.Block(K[2],(),ir.Exit(ir.Const(42,64)))))
        profile,_=owned_profile(p);r=select_hot_regions(p,profile)
        self.assertFalse(r.plans);self.assertEqual(r.records[0].status,'NO_OPTIMIZATION')
        self.assertEqual(r.records[0].score_after,r.records[0].score_before)

if __name__=='__main__':unittest.main()
