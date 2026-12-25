"""Owned virtual Linux runtime C/reference differential tests."""
import os,platform,shutil,subprocess,tempfile,unittest
from pathlib import Path
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for,verify_target
from chimera.memory import MAX_MEMORY,VIRTUAL_ARENA_LO as ARENA,VIRTUAL_ARENA_SIZE as SIZE
from chimera.elf import Segment,PF_R,PF_W,PF_X

C=lambda v:s.Const(v,64)
V=lambda i:s.Value(i,64)
B=s.Block;K=s.Key;VV=s.VValue
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())

def mmap(length):return tuple(map(C,(0,length,3,0x22,(1<<64)-1,0)))
def syscall(service,args,n,nextn,effects=()):return B(K(n),tuple(effects),s.Syscall(service,args,'rax',K(nextn)))
def make(blocks,*,segments=(),stack=None,vregs=()):
    return s.Program((s.RegDecl('rax'),s.RegDecl('base')),(),(),segments,stack,blocks[0].key,tuple(blocks),
                     tuple(s.VRegDecl(n) for n in vregs),(),linux_runtime=True)
def status(service,args,segments=()):
    return make((syscall(service,args,1,2),B(K(2),(s.ReadReg(V(0),'rax'),),s.Exit(V(0)))),segments=segments)
def mixed():
    # Runtime mmap, actual 16-byte operations, FS base set inside mmap,
    # GET_FS to an initially undefined stack, and TID registration does not write.
    return make((
      syscall('mmap_anon',mmap(17),1,2),
      syscall('arch_prctl',(C(0x1002),V(2)),2,3,(
          s.ReadReg(V(0),'rax'),s.WriteReg('base',V(0)),
          s.VMovD(VV(0),s.Const(0x5a,32)),s.VUnpackLo8(VV(1),VV(0),VV(0)),
          s.VShuffleLo16(VV(2),VV(1),0),s.VShuffle32(VV(3),VV(2),0x44),
          s.VStore(V(0),VV(3),16),
          s.Alu(V(2),'add',V(0),C(8)))),
      syscall('arch_prctl',(C(0x1003),C(0x8000)),3,4),
      syscall('set_tid_address',(C(0x8010),),4,5),
      syscall('write',(C(1),C(0x8000),C(8)),5,6),
      syscall('write',(C(1),V(0),C(32)),6,7,(
          s.ReadReg(V(0),'base'),s.VLoad(VV(0),V(0),16),
          s.VStore(V(0),VV(0),16))),
      B(K(7),(s.FSLoad(s.Value(0,8),-8),s.Cast(V(1),s.Value(0,8),'zext')),s.Exit(V(1))),
    ),stack=s.Stack(0x8000,64))
def boundary_faults():
    yield make((B(K(1),(),s.GuestTrap()),))
    yield make((B(K(1),(),s.Goto(K(1))),))
    # Two adjacent guest allocations remain distinct mapped ranges.
    for effect in (s.Load(V(0),C(ARENA+4092)),s.VLoad(VV(0),C(ARENA+4092))):
        yield make((syscall('mmap_anon',mmap(1),1,2),syscall('mmap_anon',mmap(1),2,3),
                    B(K(3),(effect,),s.Exit(C(0)))))
    yield make((B(K(1),(s.FSLoad(V(0),0),),s.Exit(C(0))),))
    for disp in (-0x1001,-(1<<63),(1<<63)-1,16):
        yield make((syscall('arch_prctl',(C(0x1002),C(0x1000)),1,2),
                   B(K(2),(s.FSLoad(V(0),disp),),s.Exit(C(0)))),
                   segments=(Segment(0x1000,b'a'*16,16,PF_R),))
    # Setting FS on stack is permitted without initialized data; read faults.
    yield make((syscall('arch_prctl',(C(0x1002),C(0x8000)),1,2),
                B(K(2),(s.FSLoad(V(0),0),),s.Exit(C(0)))),stack=s.Stack(0x8000,64))
    # TID registration must not initialize any stack bytes.
    yield make((syscall('set_tid_address',(C(0x8000),),1,2),
                B(K(2),(s.Load(V(0),C(0x8000)),),s.Exit(C(0)))),stack=s.Stack(0x8000,64))
    yield make((B(K(1),(s.Load(V(0),C((1<<64)-3)),),s.Exit(C(0))),))
    yield make((B(K(1),(s.Load(V(0),C(0x1000)),),s.Exit(C(0))),),segments=(Segment(0x1000,b'abc',8,PF_X),))
    yield make((syscall('write',(C(1),C(0x1000),C(8)),1,2),B(K(2),(),s.Exit(C(0)))))
    yield make((syscall('mmap_anon',mmap(16),1,2),B(K(2),(s.VLoad(VV(0),C(ARENA+1),16),),s.Exit(C(0)))))

class SourceTests(unittest.TestCase):
    def test_runtime_opt_in_and_no_passthrough(self):
        p=mixed();text=emit_c(p)
        self.assertIn('virtual_arena',text);self.assertIn('guest_resolve',text)
        self.assertIn('guest_fs_load',text);self.assertIn('ir_vstore',text)
        for forbidden in ('syscall(', 'mmap(', 'arch_prctl(', 'set_tid_address('):
            # The three guest_* names are expected; no raw host calls.
            if forbidden=='syscall(' or forbidden=='mmap(':self.assertNotIn(forbidden,text)
            else:self.assertNotIn(' '+forbidden,text)
        with self.assertRaisesRegex(s.InvalidIR,'freestanding'):emit_c(p,freestanding=True)
        with self.assertRaises(s.InvalidIR):
            from dataclasses import replace
            emit_c(replace(p,linux_runtime=False))
    def test_scalar_source_unchanged_scope(self):
        p=s.Program((s.RegDecl('rax'),),(),(),(),None,K(1),(B(K(1),(),s.Exit(C(0))),))
        self.assertNotIn('virtual_arena',emit_c(p))

class RuntimeExecution(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.work=Path(self.temp.name)
        self.env=os.environ.copy();self.env.setdefault('ZIG_LOCAL_CACHE_DIR',str(self.work/'zl'));self.env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(self.work/'zg'))
    def target(self,arch):
        emulator=None if HOST==arch else (shutil.which('qemu-'+arch) or shutil.which('qemu-'+arch+'-static'))
        if HOST!=arch and not emulator:self.skipTest('QEMU target unavailable')
        try:cc=compiler_for(arch)
        except RuntimeError as e:self.skipTest(str(e))
        return cc,emulator
    def check(self,p,arch,cc,emu,index):
        c=self.work/f'fixture{index}.c';exe=self.work/f'fixture{index}';c.write_text(emit_c(p))
        build=subprocess.run([*cc,'-std=c11','-O2','-static',str(c),'-o',str(exe)],capture_output=True,env=self.env,timeout=180)
        self.assertEqual(build.returncode,0,build.stderr.decode(errors='replace'));verify_target(exe,arch)
        r=subprocess.run(([emu] if emu else [])+[str(exe)],capture_output=True,timeout=20)
        expected=evaluate(p);self.assertEqual((r.returncode,r.stdout,r.stderr),(expected.status,expected.stdout,expected.stderr))
        return expected
    def positive(self,arch):
        cc,emu=self.target(arch)
        cases=[
            (mixed(),90,(ARENA+8).to_bytes(8,'little')+b'Z'*16+bytes(16)),
            (status('arch_prctl',(C(0x1001),C(0))),234,b''),
            (status('arch_prctl',(C(0x1003),C(0x1000)),(Segment(0x1000,b'abc',8,PF_R),)),242,b''),
            (status('arch_prctl',(C(0x1002),C(1<<47))),234,b''),
            (status('set_tid_address',(C(0x1000),)),242,b''),
            (status('mmap_anon',(C(0),C(1),C(7),C(0x22),C((1<<64)-1),C(0))),234,b''),
            (make((syscall('mmap_anon',mmap(SIZE),1,2),syscall('mmap_anon',mmap(1),2,3),
                   B(K(3),(s.ReadReg(V(0),'rax'),),s.Exit(V(0))))),244,b''),
            (status('mmap_anon',mmap(4097),(Segment(0x1000,b'',MAX_MEMORY-4096,PF_X),)),244,b''),
            # Failure does not advance arena; a later valid request returns first page.
            (make((syscall('mmap_anon',mmap(4097),1,2),syscall('mmap_anon',mmap(4096),2,3),
                   B(K(3),(s.ReadReg(V(0),'rax'),s.Alu(V(1),'sub',V(0),C(ARENA))),s.Exit(V(1)))),
                   segments=(Segment(0x1000,b'',MAX_MEMORY-4096,PF_X),)),0,b''),
        ]
        for i,(p,code,out) in enumerate(cases):
            with self.subTest(index=i):r=self.check(p,arch,cc,emu,i);self.assertEqual((r.status,r.stdout),(code,out))
    def negative(self,arch):
        cc,emu=self.target(arch)
        for i,p in enumerate(boundary_faults()):
            with self.subTest(index=i):r=self.check(p,arch,cc,emu,i);self.assertEqual(r.status,125)
    def test_x86_runtime(self):self.positive('x86_64')
    def test_arm_runtime(self):self.positive('aarch64')
    def test_x86_faults(self):self.negative('x86_64')
    def test_arm_faults(self):self.negative('aarch64')

if __name__=='__main__':unittest.main()
