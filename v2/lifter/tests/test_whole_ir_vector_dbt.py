"""Opt-in DBT vector differential checks for original owned typed IR."""
from dataclasses import replace
import os,unittest,subprocess,tempfile
from pathlib import Path
from unittest.mock import patch
from chimera import dbt
from chimera.elf import Segment,PF_R,PF_W
from chimera.ir import schema as s
from chimera.ir.reference import ir_eval
from test_whole_ir_vector_aot import make,simple,output_block,mixed_fixture,all_shuffles,faults,HOST
from chimera.__main__ import compiler_for,verify_target
from chimera.c_lowerer import emit_c
K=s.Key; C=s.Const; V=s.Value; VV=s.VValue; B=s.Block

class Admission(unittest.TestCase):
    def test_disabled_by_default_and_explicit_only(self):
        p=simple((s.VConst(VV(0),bytes(16)),))
        with patch('chimera.dbt._compile',side_effect=AssertionError('must not compile')):
            with self.assertRaisesRegex(dbt.DBTUnsupported,'explicit opt-in'):dbt.execute(p)
            with self.assertRaisesRegex(ValueError,'invalid DBT vector mode'):dbt.execute(p,allow_vectors=1)
        dbt.admit(p,allow_vectors=True)

    def test_scalar_abi_and_per_state_memory(self):
        scalar=dbt.GuestState(simple(()));self.addCleanup(scalar.close)
        self.assertEqual(len(scalar.words),scalar.exit_slot+5)
        self.assertIsNone(scalar.vload_cb);self.assertIsNone(scalar.vstore_cb)
        p=simple((s.VConst(VV(0),bytes(16)),),segments=(Segment(0x1000,b'A'*32,32,PF_R|PF_W),),vregs=('xmm1',))
        a=dbt.GuestState(p);b=dbt.GuestState(p)
        self.addCleanup(a.close);self.addCleanup(b.close)
        self.assertEqual((len(a.words),a.vector_slots['xmm1']),(a.exit_slot+11,(a.exit_slot+5,a.exit_slot+6,a.exit_slot+7)))
        self.assertEqual(a.vstore_cb(0x1000,16,0x0706050403020100,0x0f0e0d0c0b0a0908),1)
        self.assertEqual(a.memory.read(0x1000,16),bytes(range(16)))
        self.assertEqual(a.vload_cb(0x1000,16),1)
        lo,hi=a.vector_mem_slots
        self.assertEqual((a.words[lo],a.words[hi]),(0x0706050403020100,0x0f0e0d0c0b0a0908))
        self.assertEqual((b.words[lo],b.words[hi]),(0,0))
        self.assertEqual(b.memory.read(0x1000,32),b'A'*32)
        # Failed whole-width store is atomic with respect to the model mapping.
        before=a.memory.read(0x1000,32)
        self.assertEqual(a.vstore_cb(0x1018,1,0,0),0)
        self.assertEqual(a.memory.read(0x1000,32),before)
        self.assertEqual(a.vload_cb(0x1001,16),0)
        self.assertEqual((a.words[lo],a.words[hi]),(0x0706050403020100,0x0f0e0d0c0b0a0908))
        self.assertEqual((a.memory_reads,a.memory_writes),(1,1))

available,reason=dbt.backend_status()
@unittest.skipUnless(available,reason)
class Differential(unittest.TestCase):
    def check_program(self,p,shared):
        actual=dbt.execute(p,allow_vectors=True,shared_engine=shared)
        expected=ir_eval(p)
        self.assertEqual((actual.status,actual.stdout,actual.stderr,actual.fault),
                         (expected.status,expected.stdout,expected.stderr,expected.fault))
        return actual
    def test_all_vector_ops_and_selectors(self):
        for shared in (False,True):
            for build,counts in ((mixed_fixture,(2,7)),(all_shuffles,(0,512))):
                with self.subTest(shared=shared,fixture=build.__name__):
                    p,expected=build();r=self.check_program(p,shared)
                    self.assertEqual((r.status,r.stdout,r.memory_reads,r.memory_writes),(0,expected,*counts))
    def test_faults_and_no_later_effects(self):
        for shared in (False,True):
            for name,p in faults():
                with self.subTest(shared=shared,name=name):
                    r=self.check_program(p,shared);self.assertEqual(r.status,125)
                    self.assertEqual((r.stdout,r.memory_reads,r.memory_writes),(b'',0,0))
            p=simple((s.VConst(VV(0),bytes(16)),s.ReadFlag(V(0,'bool'),'ZF')))
            self.assertEqual(self.check_program(p,shared).fault,'undefined architecture flag ZF')
            p=simple((s.VConst(VV(0),bytes(16)),s.VStore(C(0x1001,64),VV(0),16),
                      s.Store(C(0x1000,64),C(5,64))),segments=(Segment(0x1000,bytes(32),32,PF_R|PF_W),))
            self.assertEqual(self.check_program(p,shared).memory_writes,0)
    def test_scalar_stack_interop(self):
        stack=s.Stack(0x1000,64);data=bytes(range(16))
        p=make([
            B(K(1),(s.Store(C(0x1030,64),C(0x0706050403020100,64)),s.Store(C(0x1038,64),C(0x0f0e0d0c0b0a0908,64)),
                    s.VLoad(VV(0),C(0x1030,64),16),s.VStore(C(0x1020,64),VV(0),16),
                    s.Load(V(0,64),C(0x1020,64)),s.Load(V(1,64),C(0x1028,64)),
                    s.Store(C(0x2000,64),V(0,64)),s.Store(C(0x2008,64),V(1,64))),s.Goto(K(2))),
            output_block(2,0x2000,16,3),B(K(3),(),s.Exit(C(0,64)))],
            segments=(Segment(0x2000,b'',16,PF_R|PF_W),),stack=stack)
        for shared in (False,True):
            r=self.check_program(p,shared);self.assertEqual((r.stdout,r.memory_reads,r.memory_writes),(data,3,5))
    def test_hot_loop_and_program_layout_isolation(self):
        data=bytes(range(16));blocks=(
            B(K(1),(s.WriteReg('rax',C(3,64)),),s.Goto(K(2))),
            B(K(2),(s.VReadReg(VV(0),'xmm0'),s.VShuffle32(VV(1),VV(0),0x1b),s.VWriteReg('xmm0',VV(1)),
                    s.ReadReg(V(0,64),'rax'),s.Alu(V(1,64),'sub',V(0,64),C(1,64),(('zero',V(2,'bool')),)),
                    s.WriteReg('rax',V(1,64))),s.Branch(V(2,'bool'),K(3),K(2))),
            B(K(3),(s.VReadReg(VV(0),'xmm0'),s.VStore(C(0x2000,64),VV(0))),s.Goto(K(4))),
            output_block(4,0x2000,16,5),B(K(5),(),s.Exit(C(0,64))))
        p=make(blocks,segments=(Segment(0x2000,b'',16,PF_R|PF_W),),vregs=('xmm0',),vinit=(('xmm0',data),))
        other=replace(p,registers=(s.RegDecl('extra'),*p.registers),
                      vector_registers=(s.VRegDecl('unused'),*p.vector_registers),initial_vectors=(('xmm0',data[::-1]),))
        for shared in (False,True):
            for program,initial in ((p,data),(other,data[::-1]),(p,data)):
                r=self.check_program(program,shared)
                self.assertEqual(r.stdout,b''.join(initial[i:i+4] for i in (12,8,4,0)))
                self.assertEqual((r.compiled_blocks,dict(r.hot_counts)[2]),(5,3))
    def test_native_aot_reference_and_dbt_agree(self):
        if HOST not in ('x86_64','aarch64','riscv64'):self.skipTest('unsupported native AOT host')
        try:cc=compiler_for(HOST)
        except RuntimeError as e:self.skipTest(str(e))
        cases=(mixed_fixture()[0],dict(faults())['aligned-store-fault'])
        with tempfile.TemporaryDirectory() as td:
            env=os.environ.copy();env.setdefault('ZIG_LOCAL_CACHE_DIR',str(Path(td)/'zig-local'));env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(Path(td)/'zig-global'))
            for i,p in enumerate(cases):
                source=Path(td)/f'case{i}.c';exe=Path(td)/f'case{i}'
                source.write_text(emit_c(p))
                r=subprocess.run([*cc,'-std=c11','-O2','-static',str(source),'-o',str(exe)],
                                 capture_output=True,timeout=180,env=env)
                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));verify_target(exe,HOST)
                aot=subprocess.run([str(exe)],capture_output=True,timeout=20)
                for shared in (False,True):
                    db=self.check_program(p,shared)
                    self.assertEqual((db.status,db.stdout,db.stderr),(aot.returncode,aot.stdout,aot.stderr))
    def test_native_vector_ir_no_guest_pointer_cast(self):
        p=simple((s.VReadReg(VV(0),'xmm0'),
                  s.VShuffle32(VV(1),VV(0),0x1b),
                  s.VStore(C(0x1000,64),VV(1))),
                 segments=(Segment(0x1000,b'',16,PF_R|PF_W),),vregs=('xmm0',),vinit=(('xmm0',bytes(range(16))),))
        state=dbt.GuestState(p);self.addCleanup(state.close)
        n=dbt._compile(p.blocks[0],state,{p.entry:0});self.addCleanup(n.close)
        source=str(n.module)
        self.assertIn('shufflevector',source);self.assertNotIn('inttoptr',source)
        self.assertEqual(n(state),dbt.EXIT)
        self.assertEqual(state.memory.read(0x1000,16),bytes(range(12,16))+bytes(range(8,12))+bytes(range(4,8))+bytes(range(4)))

if __name__=='__main__':unittest.main()
