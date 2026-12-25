"""Regression audit of per-run verified-region cache and dynamic guards.

Only synthetic, owned scalar IR; no external executable or timings. A
compiled candidate cannot authorize a later visit with changed definedness
or a depleted guest budget, and cannot survive a different Program/run.
"""
import unittest
from unittest.mock import patch
import z3
from chimera import dbt
from chimera.ir import schema as ir

K0,K1,K2,K3=(ir.Key(i) for i in range(4))
REGS=(ir.RegDecl('rax'),ir.RegDecl('rcx'))
FULL=ir.mask(64)

def loop_fixture(increment):
    a,r,f=ir.Value(0,64),ir.Value(1,64),ir.Value(2,'bool')
    def arithmetic(k,n,delta):
        return ir.Block(k,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(delta,64)),ir.WriteReg('rax',r)),ir.Goto(n))
    loop=ir.Block(K2,(ir.ReadReg(a,'rcx'),ir.Alu(r,'sub',a,ir.Const(1,64),(('zero',f),)),ir.WriteReg('rcx',r)),ir.Branch(f,K3,K0))
    exit_block=ir.Block(K3,(ir.ReadReg(a,'rax'),),ir.Exit(a))
    return ir.Program(REGS,(('rax',42,FULL),('rcx',3,FULL)),(),(),None,K0,
                      (arithmetic(K0,K1,increment),arithmetic(K1,K2,0),loop,exit_block))

def flag_invalidation_fixture():
    f=ir.Value(0,'bool');a,r=ir.Value(0,64),ir.Value(1,64)
    b0=ir.Block(K0,(ir.ReadFlag(f,'CF'),ir.WriteFlag('ZF',f)),ir.Goto(K1))
    b1=ir.Block(K1,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(0,64)),ir.WriteReg('rax',r)),ir.Goto(K2))
    # First region entry is valid; following block explicitly undefines CF,
    # so the next entry must fault on the original ReadFlag, not use cache.
    b2=ir.Block(K2,(ir.WriteFlag('CF',None),),ir.Branch(ir.Const(True,'bool'),K0,K3))
    return ir.Program(REGS,(('rax',42,FULL),),(('CF',True),),(),None,K0,
                      (b0,b1,b2,ir.Block(K3,(),ir.Exit(ir.Const(0,64)))))

def observable(r):
    return (r.status,r.stdout,r.stderr,r.steps,r.fault,r.hot_counts,r.memory_reads,r.memory_writes)

class TestRegionCacheAudit(unittest.TestCase):
    def compare(self,p,**kw):
        baseline=dbt.execute(p,shared_engine=True,**kw)
        optimized=dbt.execute(p,shared_engine=True,verified_region_heads=(K0,),**kw)
        self.assertEqual(observable(baseline),observable(optimized))
        return optimized

    def test_cached_region_rechecks_flag_definedness_on_next_visit(self):
        r=self.compare(flag_invalidation_fixture())
        self.assertEqual(r.status,125);self.assertEqual(r.fault,'undefined architectural state')
        self.assertEqual(r.steps,12);self.assertEqual(r.hot_counts,((0,2),(1,1),(2,1)))
        self.assertEqual(r.region_prepared,1);self.assertEqual(r.compiled_regions,1)
        self.assertEqual(r.region_hits,1);self.assertEqual(r.region_shadow_checks,1)
        self.assertEqual(r.region_fallbacks,1)

    def test_cached_region_rechecks_guest_budget_on_next_visit(self):
        r=self.compare(loop_fixture(0),max_steps=16)
        self.assertEqual(r.status,125);self.assertEqual(r.fault,'DBT step budget exceeded')
        self.assertEqual(r.steps,16);self.assertEqual(r.hot_counts,((0,2),(1,1),(2,1)))
        self.assertEqual(r.compiled_regions,1);self.assertEqual(r.region_hits,1)
        self.assertEqual(r.region_shadow_checks,1);self.assertEqual(r.region_fallbacks,1)

    def test_same_pc_different_programs_recompile_and_close_per_run(self):
        actual=dbt._compile;compiled=[]
        def observe(block,state,indices,shared=None,**kwargs):
            native=actual(block,state,indices,shared,**kwargs)
            if kwargs.get('region_symbol'):compiled.append((native,shared))
            return native
        with patch('chimera.dbt._compile',side_effect=observe):
            a=self.compare(loop_fixture(0))
            b=self.compare(loop_fixture(1))
        self.assertEqual((a.status,b.status),(42,45))
        for result in (a,b):
            self.assertEqual(result.compiled_regions,1)
            self.assertEqual(result.region_hits,3);self.assertEqual(result.region_shadow_checks,3)
            self.assertEqual(result.region_fallbacks,0)
        self.assertEqual(len(compiled),2)
        first,second=compiled
        self.assertIsNot(first[0],second[0]);self.assertIsNot(first[1],second[1])
        for native,engine in compiled:
            self.assertIsNone(native.fn);self.assertIsNone(native.engine)
            self.assertIsNone(engine.engine)

if __name__=='__main__':unittest.main()
