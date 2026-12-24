"""Owned typed fixtures: permissions and complete guest-region boundaries."""
import os, platform, shutil, subprocess, tempfile, unittest
from pathlib import Path
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for, verify_target
from chimera.elf import Segment, PF_R, PF_W

C=lambda n:s.Const(n,64)
K=s.Key
B=s.Block
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())
RO=0x1000
WO=0x2000
RW=0x3000
ADJ=RW+8

def fixture(effect):
    """Emit an observable marker before exercising one checked typed effect."""
    return s.Program((s.RegDecl('rax'),),(),(),
        (Segment(RO,b'OK',2,PF_R),Segment(WO,b'abcdefgh',8,PF_W),
         Segment(RW,b'12345678',8,PF_R|PF_W),
         Segment(ADJ,b'ABCDEFGH',8,PF_R|PF_W)),
        None,K(1),(
            B(K(1),(),s.Syscall('write',(C(1),C(RO),C(2)),'rax',K(2))),
            B(K(2),(effect,),s.Exit(C(42))),
        ),linux_runtime=True)

def cases():
    yield fixture(s.Store(C(WO),C(0))),42,b''
    yield fixture(s.Load(s.Value(0,64),C(WO))),125,b'CHIMERA: guest memory fault at PC 0x2: permission denied at 0x2000\n'
    yield fixture(s.Store(C(RO),s.Const(0,8))),125,b'CHIMERA: guest memory fault at PC 0x2: permission denied at 0x1000\n'
    yield fixture(s.Store(C(RW+4),C(0))),125,b'CHIMERA: guest memory fault at PC 0x2: unmapped or cross-region access 0x3004+8\n'

class AOTPermissionParity(unittest.TestCase):
    def check_target(self,arch):
        emu=None if HOST==arch else (shutil.which('qemu-'+arch) or shutil.which('qemu-'+arch+'-static'))
        if HOST!=arch and not emu:self.skipTest('QEMU target unavailable')
        try:cc=compiler_for(arch)
        except RuntimeError as exc:self.skipTest(str(exc))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            env=os.environ.copy()
            env.setdefault('ZIG_LOCAL_CACHE_DIR',str(root/'zl'))
            env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(root/'zg'))
            for i,(p,status,err) in enumerate(cases()):
                with self.subTest(arch=arch,case=i):
                    ref=evaluate(p)
                    expected=(status,b'OK',err)
                    self.assertEqual((ref.status,ref.stdout,ref.stderr),expected)
                    c=root/f'fixture{i}.c'
                    exe=root/f'fixture{i}'
                    c.write_text(emit_c(p))
                    proc=subprocess.run([*cc,'-std=c11','-O2','-static',str(c),'-o',str(exe)],
                        capture_output=True,env=env,timeout=180)
                    self.assertEqual(proc.returncode,0,proc.stderr.decode(errors='replace'))
                    verify_target(exe,arch)
                    r=subprocess.run(([emu] if emu else [])+[str(exe)],capture_output=True,timeout=20)
                    self.assertEqual((r.returncode,r.stdout,r.stderr),expected)

    def test_x86(self):self.check_target('x86_64')
    def test_arm(self):self.check_target('aarch64')
    def test_riscv(self):self.check_target('riscv64')

if __name__=='__main__':unittest.main()
