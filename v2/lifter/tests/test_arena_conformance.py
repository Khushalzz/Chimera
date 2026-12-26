"""Bounded arena conformance on original typed fixtures only."""
import os, platform, shutil, subprocess, tempfile, unittest
from pathlib import Path
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.dbt import execute, backend_status
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for, verify_target
from chimera.elf import Segment, PF_R, PF_W
from chimera.memory import (GuestMemory, MemoryFault, PAGE_SIZE as PAGE,
                            VIRTUAL_ARENA_LO as ARENA, VIRTUAL_ARENA_SIZE as SIZE)

C=lambda x:s.Const(x,64)
V=lambda n:s.Value(n,64)
BUF=0x1000
MARK1=0x1122334455667788
MARK2=0x8877665544332211
MASK=(1<<64)-1

def request(length):
    return tuple(map(C,(0,length,3,0x22,MASK,0)))

def block(n, effects, term):
    return s.Block(s.Key(n),tuple(effects),term)

def alloc(n,length,effects=()):
    return block(n,effects,s.Syscall('mmap_anon',request(length),'rax',s.Key(n+1)))

def save(offset):
    return (s.ReadReg(V(0),'rax'),s.Store(C(BUF+offset),V(0)))

def fixture():
    # First allocation rounds 4097 to 8192; second is contiguous but distinct.
    tail=ARENA+2*PAGE-8
    second=ARENA+2*PAGE
    return s.Program((s.RegDecl('rax'),),(),(),
        (Segment(BUF,b'',88,PF_R|PF_W),),None,s.Key(1),(
            alloc(1,PAGE+1),
            alloc(2,0,(*save(0),s.Load(V(1),C(tail)),s.Store(C(BUF+8),V(1)),
                        s.Store(C(tail),C(MARK1)))),
            alloc(3,1,save(16)),
            alloc(4,SIZE+1,(*save(24),s.Load(V(1),C(second)),s.Store(C(BUF+32),V(1)),
                        s.Store(C(second),C(MARK2)),
                        s.Load(V(2),C(tail)),s.Store(C(BUF+40),V(2)),
                        s.Load(V(3),C(second)),s.Store(C(BUF+48),V(3)))),
            alloc(5,SIZE,save(56)),
            alloc(6,1,save(64)),
            block(7,(*save(72),s.Load(V(1),C(second+PAGE)),s.Store(C(BUF+80),V(1))),
                  s.Syscall('write',(C(1),C(BUF),C(88)),'rax',s.Key(8))),
            block(8,(),s.Exit(C(42))),
        ),linux_runtime=True)

EXPECTED=b''.join((x&MASK).to_bytes(8,'little') for x in (
    ARENA,0,-22,ARENA+2*PAGE,0,MARK1,MARK2,-22,-12,ARENA+3*PAGE,0))

class ArenaConformance(unittest.TestCase):
    def expected(self):
        p=fixture()
        ref=evaluate(p)
        self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,EXPECTED,b'',None))
        return p,ref

    def test_reference_and_dbt_full_width(self):
        p,ref=self.expected()
        # Fresh allocations across independent invocations also reset.
        self.assertEqual(evaluate(p).stdout,EXPECTED)
        if not backend_status()[0]:self.skipTest('optional LLVM DBT unavailable')
        for shared in (False,True):
            with self.subTest(shared=shared):
                got=execute(p,allow_linux_runtime=True,shared_engine=shared)
                self.assertEqual((got.status,got.stdout,got.stderr,got.fault,got.steps),
                    (ref.status,ref.stdout,ref.stderr,ref.fault,ref.steps))

    def check_aot(self,arch):
        p,ref=self.expected()
        host={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())
        emu=None if host==arch else (shutil.which('qemu-'+arch) or shutil.which('qemu-'+arch+'-static'))
        if host!=arch and not emu:self.skipTest('QEMU target unavailable')
        try:cc=compiler_for(arch)
        except RuntimeError as e:self.skipTest(str(e))
        with tempfile.TemporaryDirectory() as d:
            c=Path(d)/'owned.c';exe=Path(d)/'owned';c.write_text(emit_c(p))
            env=os.environ.copy();env.setdefault('ZIG_LOCAL_CACHE_DIR',str(Path(d)/'zl'))
            env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(Path(d)/'zg'))
            proc=subprocess.run([*cc,'-std=c11','-O2','-static',str(c),'-o',str(exe)],
                capture_output=True,env=env,timeout=180)
            self.assertEqual(proc.returncode,0,proc.stderr.decode(errors='replace'))
            verify_target(exe,arch)
            got=subprocess.run(([emu] if emu else [])+[str(exe)],capture_output=True,timeout=20)
            self.assertEqual((got.returncode,got.stdout,got.stderr),(ref.status,ref.stdout,ref.stderr))

    def test_x86_aot(self):self.check_aot('x86_64')
    def test_arm_aot(self):self.check_aot('aarch64')

    def test_adjacent_regions_reject_crossing_store_atomically(self):
        mem=GuestMemory(())
        mem.map_zero_rw(ARENA,PAGE)
        mem.map_zero_rw(ARENA+PAGE,PAGE)
        mem.write(ARENA+PAGE-4,b'abcd')
        mem.write(ARENA+PAGE,b'efgh')
        with self.assertRaises(MemoryFault):
            mem.write(ARENA+PAGE-4,b'12345678')
        self.assertEqual(mem.read(ARENA+PAGE-4,4),b'abcd')
        self.assertEqual(mem.read(ARENA+PAGE,4),b'efgh')
        with self.assertRaises(MemoryFault):
            mem.map_zero_rw(ARENA,PAGE)
        self.assertEqual(mem.read(ARENA+PAGE-4,4),b'abcd')
        self.assertEqual(mem.read(ARENA+PAGE,4),b'efgh')

if __name__=='__main__':unittest.main()
