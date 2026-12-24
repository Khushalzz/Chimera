import unittest
from dataclasses import replace
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.dbt import execute,admit,backend_status,DBTUnsupported,GuestState
from chimera.elf import Segment,PF_R
from chimera.memory import VIRTUAL_ARENA_LO

C=lambda x:s.Const(x,64)
K=tuple(s.Key(0x2000+i) for i in range(8))
ARGS=(C(0),C(4096),C(3),C(0x22),C((1<<64)-1),C(0))

class LinuxRuntimeDBT(unittest.TestCase):
    def same(self,p,*,stdin=None,vectors=False):
        expected=evaluate(p,stdin=stdin)
        if not backend_status()[0]:self.skipTest('optional LLVM DBT unavailable')
        for shared in (False,True):
            with self.subTest(shared=shared):
                actual=execute(p,stdin=stdin,shared_engine=shared,
                               allow_vectors=vectors,allow_linux_runtime=True)
                self.assertEqual((actual.status,actual.stdout,actual.stderr,actual.steps,actual.fault),
                                 (expected.status,expected.stdout,expected.stderr,expected.steps,expected.fault))
        return expected

    def test_scalar_mmap_fs_and_get(self):
        a=s.Value(0,64);v=s.Value(1,64)
        program=s.Program((s.RegDecl('rax'),),(),(),(),s.Stack(0x8000,4096),K[0],(
            s.Block(K[0],(),s.Syscall('mmap_anon',ARGS,'rax',K[1])),
            s.Block(K[1],(s.ReadReg(a,'rax'),s.Store(a,C(42))),s.Syscall('arch_prctl',(C(0x1002),a),'rax',K[2])),
            s.Block(K[2],(),s.Syscall('arch_prctl',(C(0x1003),C(0x8000)),'rax',K[3])),
            s.Block(K[3],(),s.Syscall('write',(C(1),C(0x8000),C(8)),'rax',K[4])),
            s.Block(K[4],(),s.Syscall('set_tid_address',(C(0x8008),),'rax',K[5])),
            s.Block(K[5],(s.FSLoad(v,0),),s.Exit(v)),
        ),linux_runtime=True)
        with self.assertRaises(DBTUnsupported):admit(program)
        expected=self.same(program)
        self.assertEqual((expected.status,expected.stdout),(42,VIRTUAL_ARENA_LO.to_bytes(8,'little')))

    def test_mixed_vector_memory_input_and_signed_fs(self):
        a=s.Value(0,64);off=s.Value(1,64);result=s.Value(2,8)
        v=s.VValue(0);v2=s.VValue(1)
        data=b'abcdefghijklmnop'
        program=s.Program((s.RegDecl('rax'),s.RegDecl('base'),s.RegDecl('res')),(),(),(),s.Stack(0x8000,4096),K[0],(
            s.Block(K[0],(),s.Syscall('mmap_anon',ARGS,'rax',K[1])),
            s.Block(K[1],(s.ReadReg(a,'rax'),s.WriteReg('base',a),s.VConst(v,data),s.VStore(a,v,16)),
                    s.Syscall('read',(C(0),a,C(3)),'rax',K[2])),
            s.Block(K[2],(s.ReadReg(a,'base'),s.VLoad(v2,a,16),s.VWriteReg('xmm0',v2),s.Alu(off,'add',a,C(8))),
                    s.Syscall('arch_prctl',(C(0x1002),off),'rax',K[3])),
            s.Block(K[3],(s.FSLoad(result,-8),s.WriteReg('res',result,'zero_extend'),s.VReadReg(v,'xmm0'),s.VStore(C(0x8010),v,16)),
                    s.Syscall('arch_prctl',(C(0x1003),C(0x8000)),'rax',K[4])),
            s.Block(K[4],(),s.Syscall('write',(C(1),C(0x8000),C(8)),'rax',K[5])),
            s.Block(K[5],(),s.Syscall('write',(C(1),C(0x8010),C(16)),'rax',K[6])),
            s.Block(K[6],(s.ReadReg(a,'res'),),s.Exit(a)),
        ),vector_registers=(s.VRegDecl('xmm0'),),linux_runtime=True)
        with self.assertRaises(DBTUnsupported):admit(program,allow_vectors=True)
        with self.assertRaises(DBTUnsupported):admit(program,allow_linux_runtime=True)
        state=GuestState(program);old=GuestState(replace(program,linux_runtime=False,blocks=(s.Block(K[0],(),s.Exit(C(0))),)))
        try:
            self.assertEqual(state.vector_slots,old.vector_slots)
            self.assertEqual(state.vector_mem_slots,old.vector_mem_slots)
            self.assertEqual(state.named_fault_slot,old.named_fault_slot)
            self.assertEqual(state.arg_slots[:3],old.arg_slots)
            self.assertEqual(len(state.arg_slots),6)
            self.assertEqual(len(set((*state.arg_slots,state.mem_slot,*state.vector_mem_slots,state.named_fault_slot,*state.vector_slots['xmm0']))),13)
        finally:
            state.close();old.close()
        with self.assertRaises(ValueError):execute(program,allow_vectors=True,allow_linux_runtime=True)
        expected=self.same(program,stdin=b'XYZ',vectors=True)
        self.assertEqual((expected.status,expected.stdout),(88,(VIRTUAL_ARENA_LO+8).to_bytes(8,'little')+b'XYZdefghijklmnop'))

    def test_service_errors_and_faults(self):
        r=s.Value(0,64)
        for service,args,status in (
            ('arch_prctl',(C(0x1001),C(0)),234),
            ('arch_prctl',(C(0x1003),C(0x1000)),242),
            ('set_tid_address',(C(0x1000),),242),
            ('mmap_anon',(C(0),C(4096),C(7),C(0x22),C((1<<64)-1),C(0)),234),
            ('mmap_anon',(C(0),C(4096),C(3),C(0x22),C((1<<64)-1),C(1)),234),
        ):
            with self.subTest(service=service,args=args):
                program=s.Program((s.RegDecl('rax'),),(),(),(Segment(0x1000,b'x',8,PF_R),),None,K[0],(
                    s.Block(K[0],(),s.Syscall(service,args,'rax',K[1])),
                    s.Block(K[1],(s.ReadReg(r,'rax'),),s.Exit(r)),
                ),linux_runtime=True)
                actual=self.same(program)
                self.assertEqual((actual.status,actual.stderr,actual.fault),(status,b'',None))
        for disp in (0,-(1<<63),(1<<63)-1):
            p=s.Program((s.RegDecl('rax'),),(),(),(Segment(0x1000,b'x',8,PF_R),),None,K[0],(
                s.Block(K[0],(),s.Syscall('arch_prctl',(C(0x1002),C(0x1000)),'rax',K[1])),
                s.Block(K[1],(s.FSLoad(r,disp),),s.Exit(r)),
            ),linux_runtime=True)
            out=self.same(p)
            if disp:self.assertEqual((out.status,out.fault),(125,'invalid virtual FS read'))
            else:self.assertEqual(out.status,ord('x'))
