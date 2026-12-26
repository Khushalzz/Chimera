import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch
import z3
from chimera.ir import schema as ir
from chimera import superopt as so
from chimera.verify.smt import PROVEN_EQUIVALENT,COUNTEREXAMPLE

def fixture():
    a=ir.Value(0,64);r=ir.Value(1,64);k=ir.Key(0);end=ir.Key(1)
    b=ir.Block(k,(ir.ReadReg(a,'rax'),ir.Alu(r,'add',a,ir.Const(0,64)),ir.WriteReg('rax',r)),ir.Goto(end))
    return ir.Program((ir.RegDecl('rax'),),(),(),(),None,k,(b,ir.Block(end,(),ir.Exit(ir.Const(0,64)))))

class TestSuperopt(unittest.TestCase):
    def test_local_rewrite_and_cache_reverify(self):
        p=fixture();calls=[]
        f,v=so.fuzz_equivalent,so.verify_equivalent
        def fuzz(*a,**kw):
            calls.append(('fuzz',kw['cases']));return f(*a,**kw)
        def verify(*a,**kw):
            calls.append(('verify',None));return v(*a,**kw)
        with tempfile.TemporaryDirectory() as td,patch.object(so,'fuzz_equivalent',fuzz),patch.object(so,'verify_equivalent',verify):
            cache=Path(td)/'cache.json'
            r=so.optimize_superopt(p,cache_path=cache)
            self.assertEqual(r.records[0].status,PROVEN_EQUIVALENT)
            self.assertLess(so.cost(r.program.blocks[0]),so.cost(p.blocks[0]))
            before=cache.read_bytes();r2=so.optimize_superopt(p,cache_path=cache)
            self.assertEqual(r2.records[0].source,'cache')
            self.assertEqual(r2.records[0].status,PROVEN_EQUIVALENT)
            self.assertEqual(r2.program,r.program);self.assertEqual(cache.read_bytes(),before)
            self.assertEqual(calls,[('fuzz',10000),('verify',None)]*2)
            data=json.loads(before);entry=next(iter(data['entries'].values()));entry['candidate']='0'*64;cache.write_text(json.dumps(data))
            r3=so.optimize_superopt(p,cache_path=cache)
            self.assertEqual(r3.records[0].source,'provider');self.assertEqual(r3.program,r.program)

    def test_bad_proposal_then_one_repair(self):
        class Provider(so.LocalRuleProvider):
            def __init__(self):self.feedback=[]
            def propose(self,b,feedback=None):
                self.feedback.append(feedback)
                if feedback is None:return so.Proposal('wrong',replace(b,effects=()))
                return self.replay(b,'fold-identity-cse')
        p=fixture();provider=Provider();r=so.optimize_superopt(p,provider=provider)
        self.assertEqual([x.status for x in r.records],[COUNTEREXAMPLE,PROVEN_EQUIVALENT])
        self.assertEqual(len(provider.feedback),2)
        self.assertTrue(provider.feedback[1].result.input_regs)
        self.assertNotEqual(r.program,p)

    def test_wrong_repair_cannot_replace_original(self):
        class Wrong(so.LocalRuleProvider):
            def propose(self,b,feedback=None):return so.Proposal('wrong',replace(b,effects=()))
        p=fixture();r=so.optimize_superopt(p,provider=Wrong())
        self.assertEqual(r.program,p);self.assertEqual(len(r.records),2)
        self.assertTrue(all(x.status==COUNTEREXAMPLE for x in r.records))

    def test_memory_branch_and_budget_stay_original(self):
        p=fixture();b=p.blocks[0]
        mem=replace(b,effects=(ir.Load(ir.Value(0,64),ir.Const(0,64)),));q=replace(p,blocks=(mem,p.blocks[1]))
        self.assertEqual(so.optimize_superopt(q).program,q)
        self.assertEqual(so.optimize_superopt(p,max_candidates=0).program,p)
        branch=replace(b,terminator=ir.Branch(ir.Const(True,'bool'),ir.Key(1),ir.Key(1)));q=replace(p,blocks=(branch,p.blocks[1]))
        self.assertEqual(so.optimize_superopt(q).program,q)

    def test_noncache_file_is_never_overwritten(self):
        p=fixture()
        with tempfile.TemporaryDirectory() as td:
            cache=Path(td)/'document';original=b'not cache';cache.write_bytes(original)
            with self.assertRaises(ValueError):so.optimize_superopt(p,cache_path=cache)
            self.assertEqual(cache.read_bytes(),original)
            link=Path(td)/'link';link.symlink_to(cache)
            with self.assertRaises(ValueError):so.optimize_superopt(p,cache_path=link)
            self.assertEqual(cache.read_bytes(),original)

    def test_canonical_and_terminator_alias(self):
        p=fixture();b=p.blocks[0]
        self.assertEqual(so.digest(b),so.digest(replace(b)))
        self.assertNotEqual(so.digest(ir.Const(True,'bool')),so.digest(ir.Const(1,8)))
        # Alias remapping even though non-Goto blocks are excluded by proof gate.
        q=replace(b,terminator=ir.Exit(ir.Value(1,64)))
        self.assertEqual(so._identity_cse(q).terminator,ir.Exit(ir.Value(0,64)))

    def test_dynamic_calls_cli_owned_fib(self):
        fixture_dir=Path(__file__).parent/'fixtures'
        flags=['-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector','-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-optimize-sibling-calls']
        def run(args):
            return subprocess.run([str(x) for x in args],capture_output=True,timeout=240)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);entry=root/'entry.o';obj=root/'fib.o';exe=root/'fib';cache=root/'cache.json';generated=root/'out.c';dest=root/'out'
            for cmd in (['as','--64','-o',entry,fixture_dir/'c_entry.S'],
                        ['gcc','-c','-O2',*flags,fixture_dir/'c_fib_recursive.c','-o',obj],
                        ['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',exe,entry,obj]):
                proc=run(cmd);self.assertEqual(proc.returncode,0,proc.stderr)
            cmd=[sys.executable,'-m','chimera','superopt',exe,'--cache',cache,'--emit-c',generated]
            proc=run(cmd);self.assertNotEqual(proc.returncode,0);self.assertIn(b'static call depth',proc.stderr)
            self.assertFalse(cache.exists());self.assertFalse(generated.exists())
            proc=run([*cmd,'--dynamic-calls']);self.assertEqual(proc.returncode,0,proc.stderr)
            report=json.loads(proc.stdout);self.assertTrue(report['dynamic_calls']);self.assertFalse(report['executed_guest'])
            proc=run(['gcc','-static','-O2',generated,'-o',dest]);self.assertEqual(proc.returncode,0,proc.stderr)
            for binary in (exe,dest):
                proc=run([binary]);self.assertEqual((proc.returncode,proc.stdout,proc.stderr),(42,b'',b''))

if __name__=='__main__':unittest.main()
