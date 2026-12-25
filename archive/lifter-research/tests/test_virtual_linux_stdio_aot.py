"""Owned typed C/reference virtual stdio parity fixtures."""
import os,platform,shutil,struct,subprocess,tempfile,unittest
from dataclasses import replace
from chimera import dbt
from pathlib import Path
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.elf import Segment,PF_R,PF_W
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for,verify_target

HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())
C=lambda n:s.Const(n,64)
V=lambda i:s.Value(i,64)
K=s.Key;B=s.Block;P=0x1000;DATA=0x3000;CAP=4*1024*1024
U=(1<<64)-1

def syscall(service,args,idx,nxt,effects=()):
    return B(K(idx),tuple(effects),s.Syscall(service,tuple(C(x) if type(x) is int else x for x in args),'rax',K(nxt)))
def make(blocks,*,segments=(),stack=None):
    return s.Program((s.RegDecl('rax'),s.RegDecl('saved')),(),(),segments,stack,blocks[0].key,tuple(blocks),linux_runtime=True)
def status(service,args,*,segments=(),stack=None,effects=()):
    return make((syscall(service,args,1,2,effects),B(K(2),(s.ReadReg(V(0),'rax'),),s.Exit(V(0)))),segments=segments,stack=stack)
def table(entries):
    return Segment(P,b''.join(struct.pack('<QQ',*e) for e in entries),16*len(entries),PF_R)
def poll_data(records):
    return b''.join(struct.pack('<IHH',*e) for e in records)
def write_then_status(poll_buffer):
    return make((
       syscall('poll_stdio',(P,3,0),1,2),
       syscall('write',(1,P,24),2,3,(s.ReadReg(V(0),'rax'),s.WriteReg('saved',V(0)))),
       B(K(3),(s.ReadReg(V(0),'saved'),),s.Exit(V(0)))),
       segments=(Segment(P,poll_buffer,24,PF_R|PF_W),))

def reverse_shared_cap():
    # One byte emitted by writev leaves one byte less than the default budget.
    # A subsequent oversized plain write must fail before dereferencing its VA.
    return make((syscall('writev_stdio',(1,P,1),1,2),syscall('write',(1,U,CAP),2,3),
                 B(K(3),(),s.Exit(C(0)))),segments=(table(((DATA,1),)),Segment(DATA,b'A',1,PF_R)))

def fixtures():
    # Pure errno paths must not even resolve bogus pointer arguments.
    yield 'open-denied',status('open_denied',(U,U,U)),243,b'',b''
    yield 'ioctl-ok-errno',status('ioctl_nontty',(2,0x5413,U)),231,b'',b''
    yield 'ioctl-bad-fd',status('ioctl_nontty',(3,0x5413,U)),247,b'',b''
    yield 'ioctl-bad-req',status('ioctl_nontty',(0,U,U)),234,b'',b''
    original=poll_data(((0,0,0xffff),(1,0,0xffff),(2,0,0xffff)))
    clean=poll_data(((0,0,0),(1,0,0),(2,0,0)))
    yield 'poll-clears-revents',write_then_status(original),0,clean,b''
    invalid=poll_data(((0,0,0x1234),(1,0,0x5678),(3,0,0x9abc)))
    yield 'poll-late-fd-error-no-write',write_then_status(invalid),234,invalid,b''
    yield 'poll-invalid-events',write_then_status(poll_data(((0,0,1),(1,1,2),(2,0,3)))),234,poll_data(((0,0,1),(1,1,2),(2,0,3))),b''
    yield 'poll-writeonly',status('poll_stdio',(P,3,0),segments=(Segment(P,original,24,PF_W),)),242,b'',b''
    yield 'poll-bad-count',status('poll_stdio',(U,2,0)),234,b'',b''
    yield 'poll-readonly',status('poll_stdio',(P,3,0),segments=(Segment(P,original,24,PF_R),)),242,b'',b''
    # Initialize only six input bytes per stack record; revents remain undefined.
    effects=tuple(op for i in range(3) for op in (s.Store(C(P+8*i),s.Const(i,32)),s.Store(C(P+8*i+4),s.Const(0,16))))
    p=make((syscall('poll_stdio',(P,3,0),1,2,effects),syscall('write',(1,P,24),2,3),B(K(3),(),s.Exit(C(0)))),stack=s.Stack(P,64))
    yield 'poll-output-only-stack',p,0,clean,b''
    yield 'poll-undefined-input',status('poll_stdio',(P,3,0),stack=s.Stack(P,64)),125,b'',b'CHIMERA: undefined synthetic stack read\n'
    good=Segment(DATA,b'abcdef',6,PF_R)
    entries=((DATA,3),(DATA+1,3),(U,0),(DATA,2))
    yield 'writev-overlap-duplicates',status('writev_stdio',(1,P,4),segments=(table(entries),good)),8,b'abcbcdab',b''
    yield 'writev-stderr',status('writev_stdio',(2,P,1),segments=(table(((DATA,6),)),good)),6,b'',b'abcdef'
    yield 'writev-late-invalid-no-append',status('writev_stdio',(1,P,2),segments=(table(((DATA,3),(U,2))),good)),242,b'',b''
    yield 'writev-bad-fd',status('writev_stdio',(0,U,0)),247,b'',b''
    yield 'writev-zero-count',status('writev_stdio',(1,U,0)),0,b'',b''
    yield 'writev-excess-count',status('writev_stdio',(1,U,17)),234,b'',b''
    yield 'writev-overflow-length',status('writev_stdio',(1,P,2),segments=(table(((DATA,4),(DATA,U))),good)),234,b'',b''
    yield 'writev-cross-table',status('writev_stdio',(1,P,1),segments=(Segment(P,b'abc',8,PF_R),Segment(P+8,b'',8,PF_R))),242,b'',b''
    yield 'writev-undefined-table',status('writev_stdio',(1,P,1),stack=s.Stack(P,64)),125,b'',b'CHIMERA: undefined synthetic stack read\n'
    yield 'writev-undefined-payload',status('writev_stdio',(1,P,2),segments=(table(((DATA,3),(0x8000,1))),good),stack=s.Stack(0x8000,64)),125,b'',b'CHIMERA: undefined synthetic stack read\n'
    yield 'writev-later-range-priority',status('writev_stdio',(1,P,2),segments=(table(((0x8000,1),(U,2))),),stack=s.Stack(0x8000,64)),242,b'',b''
    # Shared cap: prior plain write consumes all but one byte. A valid later
    # two-byte writev must return ENOMEM without appending any of the snapshot.
    p=make((syscall('write',(1,DATA,CAP-1),1,2),syscall('writev_stdio',(1,P,1),2,3),
            B(K(3),(s.ReadReg(V(0),'rax'),),s.Exit(V(0)))),
            segments=(table(((DATA,2),)),Segment(DATA,b'',CAP,PF_R)))
    yield 'shared-cap-no-append',p,244,bytes(CAP-1),b''
    yield 'reverse-shared-cap',reverse_shared_cap(),125,b'A',b'CHIMERA: reference output budget exceeded\n'

class Sources(unittest.TestCase):
    def test_opt_in_only_no_host_service_calls(self):
        p=status('ioctl_nontty',(1,0x5413,U));source=emit_c(p)
        self.assertIn('guest_ioctl_nontty',source)
        for forbidden in (' ioctl(',' open(',' poll(',' writev(',' syscall('):self.assertNotIn(forbidden,source)
        self.assertIn('guest_output_snapshot[4194304]',source)
        with self.assertRaises(s.InvalidIR):emit_c(p,freestanding=True)
        from dataclasses import replace
        with self.assertRaises(s.InvalidIR):emit_c(replace(p,linux_runtime=False))

available,reason=dbt.backend_status()
@unittest.skipUnless(available,reason)
class DBTBudgetParity(unittest.TestCase):
    def test_runtime_exact_fault_and_scalar_legacy_text(self):
        p=reverse_shared_cap()
        expected=(125,b'A',b'CHIMERA: reference output budget exceeded\n')
        r=evaluate(p);self.assertEqual((r.status,r.stdout,r.stderr),expected)
        legacy=replace(status('write',(1,U,CAP+1)),linux_runtime=False)
        for shared in (False,True):
            with self.subTest(shared=shared):
                r=dbt.execute(p,allow_linux_runtime=True,shared_engine=shared)
                self.assertEqual((r.status,r.stdout,r.stderr),expected)
                r=dbt.execute(legacy,shared_engine=shared)
                self.assertEqual((r.status,r.stdout,r.stderr),(125,b'',b'CHIMERA: DBT output budget exceeded\n'))

class Differential(unittest.TestCase):
    def check_target(self,arch):
        qemu=None if HOST==arch else (shutil.which('qemu-'+arch) or shutil.which('qemu-'+arch+'-static'))
        if HOST!=arch and not qemu:self.skipTest('target QEMU unavailable')
        try:cc=compiler_for(arch)
        except RuntimeError as e:self.skipTest(str(e))
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);env=os.environ.copy();env.setdefault('ZIG_LOCAL_CACHE_DIR',str(d/'zl'));env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(d/'zg'))
            for name,p,code,out,err in fixtures():
                with self.subTest(fixture=name,target=arch):
                    expected=evaluate(p);self.assertEqual((expected.status,expected.stdout,expected.stderr),(code,out,err))
                    src=d/(name+'.c');exe=d/name;src.write_text(emit_c(p))
                    build=subprocess.run([*cc,'-std=c11','-O2','-static',str(src),'-o',str(exe)],capture_output=True,env=env,timeout=180)
                    self.assertEqual(build.returncode,0,build.stderr.decode(errors='replace'));verify_target(exe,arch)
                    r=subprocess.run(([qemu] if qemu else [])+[str(exe)],capture_output=True,timeout=30)
                    self.assertEqual((r.returncode,r.stdout,r.stderr),(code,out,err))
    def test_x86_stdio(self):self.check_target('x86_64')
    def test_arm_stdio(self):self.check_target('aarch64')

if __name__=='__main__':unittest.main()
