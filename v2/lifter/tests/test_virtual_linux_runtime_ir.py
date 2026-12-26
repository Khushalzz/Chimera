import unittest
from dataclasses import replace
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.dbt import admit
from chimera.memory import GuestMemory,MemoryFault,VIRTUAL_ARENA_LO,VIRTUAL_ARENA_SIZE
from chimera.elf import Segment,PF_R
from chimera.virtual_linux_runtime import VirtualLinuxRuntime,ENOMEM,EINVAL

C=lambda x:s.Const(x,64)
KEYS=tuple(s.Key(0x1000+i) for i in range(6))
MMAP=(C(0),C(4096),C(3),C(0x22),C((1<<64)-1),C(0))

class VirtualLinuxRuntimeIR(unittest.TestCase):
    def test_reference_mmap_tls_and_stack_definedness(self):
        a=s.Value(0,64);b=s.Value(1,64);out=s.Value(2,64)
        p=s.Program((s.RegDecl('rax'),s.RegDecl('base')),(),(),(),
            s.Stack(0x8000,4096),KEYS[0],(
                s.Block(KEYS[0],(),s.Syscall('mmap_anon',MMAP,'rax',KEYS[1])),
                s.Block(KEYS[1],(s.ReadReg(a,'rax'),s.WriteReg('base',a),s.Store(a,C(42))),
                        s.Syscall('arch_prctl',(C(0x1002),a),'rax',KEYS[2])),
                s.Block(KEYS[2],(),s.Syscall('arch_prctl',(C(0x1003),C(0x8000)),'rax',KEYS[3])),
                s.Block(KEYS[3],(s.Load(b,C(0x8000)),),
                        s.Syscall('write',(C(1),C(0x8000),C(8)),'rax',KEYS[4])),
                s.Block(KEYS[4],(),s.Syscall('set_tid_address',(C(0x8008),),'rax',KEYS[5])),
                s.Block(KEYS[5],(s.FSLoad(out,0),),s.Exit(out)),
            ),linux_runtime=True)
        actual=evaluate(p)
        self.assertEqual((actual.status,actual.stdout,actual.stderr,actual.fault),(42,VIRTUAL_ARENA_LO.to_bytes(8,'little'),b'',None))
        self.assertEqual(actual,evaluate(p))
        with self.assertRaises(s.InvalidIR):s.validate(replace(p,linux_runtime=False))
        self.assertIn('guest_fs_load',emit_c(p))
        with self.assertRaises(s.InvalidIR):emit_c(p,freestanding=True)
        with self.assertRaises(ValueError):admit(p)
        overlap=replace(p,segments=(Segment(VIRTUAL_ARENA_LO,b'x',1,PF_R),))
        with self.assertRaises(s.InvalidIR):s.validate(overlap)

    def test_errors_and_no_implicit_host_calls(self):
        r=s.Value(0,64)
        for service,args,code in (
            ('arch_prctl',(C(0x1001),C(0)),234),
            ('arch_prctl',(C(0x1003),C(0x1000)),242),
            ('set_tid_address',(C(0x1000),),242),
            ('mmap_anon',(C(0),C(1),C(7),C(0x22),C((1<<64)-1),C(0)),234),
        ):
            p=s.Program((s.RegDecl('rax'),),(),(),(Segment(0x1000,b'abc',8,PF_R),),None,KEYS[0],
                        (s.Block(KEYS[0],(),s.Syscall(service,args,'rax',KEYS[1])),
                         s.Block(KEYS[1],(s.ReadReg(r,'rax'),),s.Exit(r))),linux_runtime=True)
            actual=evaluate(p)
            self.assertEqual((actual.status,actual.stdout,actual.stderr,actual.fault),(code,b'',b'',None))
        fs=s.Program((s.RegDecl('rax'),),(),(),(),None,KEYS[0],(s.Block(KEYS[0],(s.FSLoad(r,0),),s.Exit(r)),),linux_runtime=True)
        self.assertEqual(evaluate(fs).status,125)
        self.assertIn('invalid virtual FS read',evaluate(fs).fault)

    def test_mmap_budget_transaction(self):
        memory=GuestMemory([])
        runtime=VirtualLinuxRuntime(memory)
        args=(0,VIRTUAL_ARENA_SIZE,3,0x22,(1<<64)-1,0)
        self.assertEqual(runtime.mmap_anon(*args),VIRTUAL_ARENA_LO)
        self.assertEqual(memory.read(VIRTUAL_ARENA_LO,4),bytes(4))
        self.assertEqual(runtime.mmap_anon(0,1,3,0x22,(1<<64)-1,0),ENOMEM)
        self.assertEqual(runtime.mmap_anon(0,1,3,0x2,(1<<64)-1,0),EINVAL)
        with self.assertRaises(MemoryFault):memory.read(VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE,1)

class UnmapTests(unittest.TestCase):
    def test_split_preserves_both_tails_and_hole(self):
        memory=GuestMemory([])
        runtime=VirtualLinuxRuntime(memory)
        base=runtime.mmap_anon(0,16384,3,34,(1<<64)-1,0)
        memory.write(base,b'a')
        memory.write(base+12288,b'b')
        self.assertEqual(runtime.munmap(base+4096,4097),0)
        self.assertEqual(runtime.munmap(base+4096,8192),0)
        self.assertEqual(memory.read(base,1),b'a')
        self.assertEqual(memory.read(base+12288,1),b'b')
        for address,size in ((base+4095,2),(base+4096,1),(base+12287,2)):
            with self.assertRaises(MemoryFault):memory.read(address,size)
            with self.assertRaises(MemoryFault):memory.write(address,bytes(size))
        for addr,size in ((base+1,4096),(base,0),(base,1<<64),(base-4096,1)):
            self.assertEqual(runtime.munmap(addr,size),EINVAL)
        self.assertEqual(runtime.mmap_anon(0,1,3,34,(1<<64)-1,0),base+16384)
