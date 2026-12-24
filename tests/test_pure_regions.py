"""Region extraction is tested separately from candidate proof."""
import unittest
import z3
from dataclasses import replace
from chimera.ir import schema as ir
from chimera.ir.regions import extract_regions,flatten,evaluate_sequence,check_extraction,propose_region,forward_written_registers
from chimera.verify.fuzzer import evaluate_block,fuzz_equivalent,TESTED_NO_COUNTEREXAMPLE
from chimera.verify.smt import PROVEN_EQUIVALENT,COUNTEREXAMPLE,verify_equivalent

REGS=(ir.RegDecl('rax'),ir.RegDecl('rbx'),ir.RegDecl('rsp'))
K0,K1,K2=ir.Key(0),ir.Key(1),ir.Key(2)
def program(blocks,stack=None):
    return ir.Program(REGS,(),(),(),stack,K0,tuple(blocks))
def chain():
    # SSA numbers restart in second block, and flag SSA is shared within its block only.
    a,r,f=ir.Value(0,8),ir.Value(1,8),ir.Value(2,'bool')
    b0=ir.Block(K0,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(1,8),(('carry',f),)),ir.WriteReg('rax',r,'merge'),ir.WriteFlag('CF',f)),ir.Goto(K1))
    flag=ir.Value(0,'bool');v=ir.Value(1,8);w=ir.Value(2,32);nf=ir.Value(3,'bool')
    b1=ir.Block(K1,(ir.ReadFlag(flag,'CF'),ir.BoolNot(nf,flag),ir.WriteFlag('ZF',nf),ir.ReadReg(v,'rax'),ir.Cast(w,v,'zext'),ir.WriteReg('rbx',w,'zero_extend')),ir.Goto(K2))
    return program((b0,b1,ir.Block(K2,(),ir.Exit(ir.Const(0,64)))))
def identities():
    a,r=ir.Value(0,64),ir.Value(1,64)
    b0=ir.Block(K0,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(0,64)),ir.WriteReg('rax',r)),ir.Goto(K1))
    b1=ir.Block(K1,(ir.ReadReg(a,'rax'),ir.Alu(r,'xor',a,ir.Const(0,64)),ir.WriteReg('rax',r)),ir.Goto(K2))
    return program((b0,b1,ir.Block(K2,(),ir.Exit(ir.Const(0,64)))))

class TestPureRegions(unittest.TestCase):
    def test_alpha_renaming_and_exact_state_differential(self):
        p=chain();region,=extract_regions(p)
        self.assertEqual(tuple(b.key for b in region.original),(K0,K1))
        self.assertEqual(region.flattened.terminator,ir.Goto(K2))
        self.assertEqual(region.flattened,flatten(REGS,region.original))
        definitions=[]
        for e in region.flattened.effects:
            if hasattr(e,'out'):definitions.append(e.out.id)
            if type(e) is ir.Alu:definitions.extend(v.id for _,v in e.flags)
        self.assertEqual(definitions,list(range(len(definitions))))
        self.assertTrue(check_extraction(REGS,region,cases=10000).passed)
        r,f=(('rax',255,255),),(('CF',False),)
        before=evaluate_sequence(REGS,region,r,f);after=evaluate_block(REGS,region.flattened,r,f)
        self.assertEqual(before,after)
        self.assertIsNone(after.fault)
        self.assertIn(('rax',0,255),after.registers)
        self.assertIn(('rbx',0,ir.mask(64)),after.registers)
        self.assertTrue(dict(after.flags)['CF']);self.assertFalse(dict(after.flags)['ZF'])

    def test_exact_fault_after_prior_architectural_effect(self):
        a=ir.Value(1,8);f=ir.Value(0,'bool')
        b0=ir.Block(K0,(ir.WriteReg('rax',ir.Const(7,8),'merge'),ir.WriteFlag('CF',None)),ir.Goto(K1))
        b1=ir.Block(K1,(ir.ReadFlag(f,'CF'),ir.ReadReg(a,'rbx')),ir.Goto(K2))
        p=program((b0,b1,ir.Block(K2,(),ir.Exit(ir.Const(0,64)))))
        r,=extract_regions(p)
        before=evaluate_sequence(REGS,r,(),());after=evaluate_block(REGS,r.flattened,(),())
        self.assertEqual(before,after)
        self.assertEqual(after.fault,'undefined architecture flag CF')
        self.assertIn(('rax',7,255),after.registers)
        self.assertTrue(check_extraction(REGS,r,cases=1000).passed)

    def test_alternate_predecessor_and_external_return_site(self):
        p=chain();x=ir.Key(9)
        # Even unreachable predecessor prevents treating K1 as an interior entry.
        extra=ir.Block(x,(),ir.Goto(K1))
        self.assertEqual(extract_regions(replace(p,blocks=(*p.blocks,extra))),())
        # Dynamic-call continuation also counts as an externally reachable site.
        extra=ir.Block(x,(),ir.DynamicCall(K2,K1,'rsp'))
        q=replace(p,blocks=(*p.blocks,extra),stack=ir.Stack(0x1000,4096))
        self.assertEqual(extract_regions(q),())

    def test_memory_branch_cycle_and_limits_rejected(self):
        p=chain();a,b,c=p.blocks
        mem=replace(b,effects=(ir.Load(ir.Value(0,64),ir.Const(0,64)),))
        self.assertEqual(extract_regions(replace(p,blocks=(a,mem,c))),())
        branch=replace(b,terminator=ir.Branch(ir.Const(True,'bool'),K2,K2))
        self.assertEqual(extract_regions(replace(p,blocks=(a,branch,c))),())
        cycle=replace(b,terminator=ir.Goto(K0))
        self.assertEqual(extract_regions(replace(p,blocks=(a,cycle,c))),())
        self.assertEqual(extract_regions(p,max_effects=5),())
        self.assertEqual(extract_regions(p,max_regions=0),())
        with self.assertRaises(ir.InvalidIR):flatten(REGS,(a,c))

    def test_proposal_is_standalone_and_proven(self):
        p=identities();region,=extract_regions(p)
        proof=propose_region(REGS,region)
        self.assertTrue(proof.extraction.passed);self.assertEqual(proof.extraction.cases,10000)
        self.assertEqual(proof.verification.status,PROVEN_EQUIVALENT)
        self.assertIsNotNone(proof.candidate)
        self.assertLess(len(proof.candidate.effects),len(region.flattened.effects))
        self.assertEqual(p,identities()) # No installation into source CFG.
        with self.assertRaises(ir.InvalidIR):
            check_extraction(REGS,replace(region,flattened=replace(region.flattened,effects=())),cases=1)

    def test_forward_full_write_across_block_boundary(self):
        p=identities();region,=extract_regions(p)
        flat=region.flattened;forwarded=forward_written_registers(REGS,flat)
        self.assertEqual(len(flat.effects),6)
        self.assertEqual(len(forwarded.effects),5)
        self.assertEqual(sum(type(e) is ir.ReadReg for e in forwarded.effects),1)
        self.assertEqual(fuzz_equivalent(REGS,flat,forwarded,cases=10000).status,TESTED_NO_COUNTEREXAMPLE)
        self.assertEqual(verify_equivalent(REGS,flat,forwarded).status,PROVEN_EQUIVALENT)
        result=propose_region(REGS,region)
        self.assertEqual(result.verification.status,PROVEN_EQUIVALENT)
        self.assertEqual(len(result.candidate.effects),3)
        self.assertEqual(p,identities())

    def test_forward_disjoint_slice_and_invalidate_overlap(self):
        v=ir.Value(0,8)
        base=(ir.WriteReg('rax',ir.Const(7,8),'merge'),
              ir.WriteReg('rax',ir.Const(3,8),'merge',8),
              ir.ReadReg(v,'rax'),
              ir.WriteReg('rbx',v,'merge'))
        b=ir.Block(K0,base,ir.Goto(K1));a=forward_written_registers(REGS,b)
        self.assertEqual(len(a.effects),3);self.assertEqual(a.effects[-1].src,ir.Const(7,8))
        self.assertEqual(fuzz_equivalent(REGS,b,a,cases=10000).status,TESTED_NO_COUNTEREXAMPLE)
        self.assertEqual(verify_equivalent(REGS,b,a).status,PROVEN_EQUIVALENT)
        overlap=replace(b,effects=(base[0],ir.WriteReg('rax',ir.Const(0xff,8),'merge',4),*base[2:]))
        self.assertEqual(forward_written_registers(REGS,overlap),overlap)
        incorrect=replace(overlap,effects=(*overlap.effects[:2],ir.WriteReg('rbx',ir.Const(7,8),'merge')))
        self.assertEqual(fuzz_equivalent(REGS,overlap,incorrect,cases=10000).status,COUNTEREXAMPLE)
        self.assertEqual(verify_equivalent(REGS,overlap,incorrect).status,COUNTEREXAMPLE)

    def test_forward_zero_extend_overwrite_and_undefined_reads(self):
        v=ir.Value(0,32);w=ir.Value(1,64)
        b=ir.Block(K0,(ir.WriteReg('rax',ir.Const(1,64)),
                       ir.WriteReg('rax',ir.Const(3,32),'zero_extend'),
                       ir.ReadReg(v,'rax'),ir.WriteReg('rbx',v,'zero_extend'),
                       ir.ReadReg(w,'rax'),ir.WriteReg('rsp',w)),ir.Goto(K1))
        a=forward_written_registers(REGS,b)
        self.assertEqual(len(a.effects),5)
        self.assertIn(ir.ReadReg(w,'rax'),a.effects)
        self.assertNotIn(ir.ReadReg(v,'rax'),a.effects)
        self.assertEqual(fuzz_equivalent(REGS,b,a,cases=10000).status,TESTED_NO_COUNTEREXAMPLE)
        self.assertEqual(verify_equivalent(REGS,b,a).status,PROVEN_EQUIVALENT)
        # No preceding explicit write: initial defined mask must remain observable.
        unknown=ir.Block(K0,(ir.ReadReg(w,'rax'),ir.WriteReg('rbx',w)),ir.Goto(K1))
        self.assertEqual(forward_written_registers(REGS,unknown),unknown)
        wrong=replace(unknown,effects=(ir.WriteReg('rbx',ir.Const(0,64)),))
        self.assertEqual(fuzz_equivalent(REGS,unknown,wrong,cases=10000).status,COUNTEREXAMPLE)
        self.assertEqual(verify_equivalent(REGS,unknown,wrong).status,COUNTEREXAMPLE)

if __name__=='__main__':unittest.main()
