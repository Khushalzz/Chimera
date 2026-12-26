"""Owned scalar region DBT prototype: exact accounting and scratch fallback."""
import unittest
from dataclasses import replace
from unittest.mock import patch
import z3
from chimera import dbt
from chimera.ir import schema as ir

K0,K1,K2,K3=(ir.Key(i) for i in range(4))
REGS=(ir.RegDecl('rax'),ir.RegDecl('rcx'))
FULL=ir.mask(64)
def loop_fixture(known=FULL):
    a,r,f=ir.Value(0,64),ir.Value(1,64),ir.Value(2,'bool')
    def identity(k,n):return ir.Block(k,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(0,64)),ir.WriteReg('rax',r)),ir.Goto(n))
    loop=ir.Block(K2,(ir.ReadReg(a,'rcx'),ir.Alu(r,'sub',a,ir.Const(1,64),(('zero',f),)),ir.WriteReg('rcx',r)),ir.Branch(f,K3,K0))
    return ir.Program(REGS,(('rax',42,known),('rcx',3,FULL)),(),(),None,K0,
                      (identity(K0,K1),identity(K1,K2),loop,ir.Block(K3,(),ir.Exit(ir.Const(42,64)))))

def fault_after_write():
    a,b=ir.Value(0,64),ir.Value(1,64)
    b0=ir.Block(K0,(ir.WriteReg('rax',ir.Const(9,64)),),ir.Goto(K1))
    b1=ir.Block(K1,(ir.ReadReg(a,'rax'),ir.WriteReg('rax',a),ir.ReadReg(b,'rcx'),ir.WriteReg('rcx',b)),ir.Goto(K2))
    return ir.Program(REGS,(),(),(),None,K0,(b0,b1,ir.Block(K2,(),ir.Exit(ir.Const(42,64)))))

def observable(r):
    return (r.status,r.stdout,r.stderr,r.steps,r.fault,r.hot_counts,r.memory_reads,r.memory_writes)

class TestVerifiedRegionDBT(unittest.TestCase):
    def compare(self,p,**kw):
        baseline=dbt.execute(p,shared_engine=True,**kw)
        optimized=dbt.execute(p,shared_engine=True,verified_region_heads=(K0,),**kw)
        self.assertEqual(observable(baseline),observable(optimized))
        return baseline,optimized

    def test_verified_loop_exact_state_and_accounting(self):
        p=loop_fixture();baseline,opt=self.compare(p)
        self.assertEqual(opt.status,42);self.assertEqual(opt.region_prepared,1)
        self.assertEqual(opt.compiled_regions,1);self.assertEqual(opt.region_hits,3)
        self.assertEqual(opt.region_shadow_checks,3);self.assertEqual(opt.region_fallbacks,0)
        self.assertEqual(baseline.compiled_regions,0);self.assertEqual(baseline.region_hits,0)
        self.assertEqual(opt.hot_counts,((0,3),(1,3),(2,3),(3,1)))
        self.assertEqual(opt.steps,37)
        self.assertEqual(p,loop_fixture())

    def test_budget_fallback_preserves_original_block_charge(self):
        baseline,opt=self.compare(loop_fixture(),max_steps=4)
        self.assertEqual(opt.fault,'DBT step budget exceeded')
        self.assertEqual(opt.steps,4);self.assertEqual(opt.hot_counts,((0,1),))
        self.assertEqual(opt.region_hits,0);self.assertEqual(opt.compiled_regions,0)
        self.assertGreaterEqual(opt.region_fallbacks,1)

    def test_undefined_entry_and_late_fault_fallback(self):
        for p,cost,hits in ((loop_fixture(0),4,((0,1),)),(fault_after_write(),7,((0,1),(1,1)))):
            with self.subTest(cost=cost):
                baseline,opt=self.compare(p)
                self.assertEqual(opt.fault,'undefined architectural state')
                self.assertEqual(opt.steps,cost);self.assertEqual(opt.hot_counts,hits)
                self.assertEqual(opt.region_hits,0);self.assertEqual(opt.compiled_regions,0)
                self.assertGreaterEqual(opt.region_fallbacks,1)

    def test_wrong_scratch_state_successor_and_callback_never_mutate_live(self):
        p=loop_fixture();baseline=dbt.execute(p,shared_engine=True)
        actual=dbt._compile
        for mode in ('architectural','successor','nonarch','callback'):
            with self.subTest(mode=mode):
                def compiler(block,state,indices,shared=None,*,region_symbol=False):
                    if not region_symbol:return actual(block,state,indices,shared)
                    class Wrong:
                        def __call__(self,scratch):
                            if mode=='architectural':scratch.words[state.regs['rax']]=999
                            if mode=='nonarch':scratch.words[state.exit_slot]=999
                            if mode=='callback':scratch.load_cb(0,1)
                            return 0xffffffff if mode=='successor' else indices[K2]
                    return Wrong()
                with patch('chimera.dbt._compile',side_effect=compiler):
                    opt=dbt.execute(p,shared_engine=True,verified_region_heads=(K0,))
                self.assertEqual(observable(opt),observable(baseline))
                self.assertEqual(opt.region_hits,0);self.assertEqual(opt.region_fallbacks,1)

    def test_mode_explicit_and_no_caller_candidate(self):
        p=loop_fixture()
        for kwargs in ({'verified_region_heads':(K0,)},
                       {'shared_engine':True,'allow_vectors':True,'verified_region_heads':(K0,)},
                       {'shared_engine':True,'allow_linux_runtime':True,'verified_region_heads':(K0,)},
                       {'shared_engine':True,'verified_region_heads':(p.blocks[0],)},
                       {'shared_engine':True,'verified_region_heads':(K0,K0)}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):dbt.execute(p,**kwargs)
        baseline=dbt.execute(p,shared_engine=True)
        missing=dbt.execute(p,shared_engine=True,verified_region_heads=(K3,))
        self.assertEqual(observable(missing),observable(baseline))
        self.assertEqual(missing.region_prepared,0);self.assertEqual(missing.compiled_regions,0)

if __name__=='__main__':unittest.main()
