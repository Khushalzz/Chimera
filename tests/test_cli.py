from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from chimera.__main__ import MACHINES, compiler_for, verify_target
from chimera.elf import load_elf
from chimera.x86_lifter import lift_x86_image
from chimera.ir.reference import ir_eval
ROOT=Path(__file__).resolve().parents[1]
FIXTURES=Path(__file__).parent/'fixtures'
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())

def run(argv,timeout=20):
    return subprocess.run([str(x) for x in argv],cwd=ROOT,capture_output=True,timeout=timeout)

class TestCLI(unittest.TestCase):
    def setUp(self):
        if HOST!='x86_64' or not shutil.which('as') or not shutil.which('ld'):
            self.skipTest('Fixtures require x86-64 GNU binutils')
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup); self.work=Path(self.temp.name)
    def build(self,name):
        obj,elf=self.work/(name+'.o'),self.work/name
        p=run(['as','--64','-o',obj,FIXTURES/(name+'.S')]); self.assertEqual(p.returncode,0,p.stderr)
        p=run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]); self.assertEqual(p.returncode,0,p.stderr)
        return elf
    def compile(self,src,dst,target):
        return run([sys.executable,'-m','chimera',src,'--target',target,'--output',dst],timeout=240)
    def check_target(self,target):
        try: compiler_for(target)
        except RuntimeError as exc: self.skipTest(str(exc))
        emulator=None if target==HOST else shutil.which('qemu-'+target)
        if target!=HOST and not emulator: self.skipTest('QEMU-user not installed; cross-target execution not validated')
        for name,expected in [('exit42',(42,b'')),('loop',(42,b'')),('write',(0,b'CHIMERA AOT\n')),('memory',(42,b'XOT\n')),('memory_index',(42,b'')),('nested_call',(42,b'')),('reused_call',(42,b'')),('stack_nested',(42,b'')),('stack_rsp',(42,b'')),('logical',(42,b'')),('call_facts',(42,b'')),('call_noreturn',(17,b''))]:
            with self.subTest(fixture=name):
                src=self.build(name); original=run([src]); self.assertEqual((original.returncode,original.stdout),expected)
                dst=self.work/(name+'-'+target); p=self.compile(src,dst,target); self.assertEqual(p.returncode,0,p.stderr)
                verify_target(dst,target); self.assertEqual(struct.unpack_from('<H',dst.read_bytes(),18)[0],MACHINES[target])
                translated=run(([emulator] if emulator else [])+[dst]); self.assertEqual((translated.returncode,translated.stdout),expected)
                reference=ir_eval(lift_x86_image(load_elf(src)))
                self.assertIsNone(reference.fault); self.assertEqual((reference.status,reference.stdout,reference.stderr),(translated.returncode,translated.stdout,translated.stderr))
    def test_native(self): self.check_target('x86_64')
    def test_aarch64(self): self.check_target('aarch64')
    def test_riscv64(self): self.check_target('riscv64')
    def test_unsupported_no_artifact(self):
        src=self.build('unsupported'); dst=self.work/'unsupported-out'; p=self.compile(src,dst,'x86_64'); self.assertNotEqual(p.returncode,0); self.assertFalse(dst.exists())
    def test_input_not_overwritten(self):
        src=self.build('exit42'); before=src.read_bytes(); p=self.compile(src,src,'x86_64'); self.assertNotEqual(p.returncode,0); self.assertEqual(src.read_bytes(),before)
    def test_memory_permission_trap(self):
        src=self.build('memory_ro')
        for target in MACHINES:
            with self.subTest(target=target):
                emu=None if target==HOST else shutil.which('qemu-'+target)
                if target!=HOST and emu is None: continue
                try: compiler_for(target)
                except RuntimeError: continue
                dst=self.work/('memory_ro-'+target)
                p=self.compile(src,dst,target);self.assertEqual(p.returncode,0,p.stderr)
                p=run(([emu] if emu else [])+[dst]);self.assertEqual(p.returncode,125);self.assertIn(b'guest memory fault',p.stderr)
    def test_static_stack_rejections(self):
        for fixture,reason in [('recursive',b'static call depth'),('entry_ret',b'approved continuation'),('undefined_test',b'undefined guest register')]:
            with self.subTest(fixture=fixture):
                src=self.build(fixture); dst=self.work/(fixture+'-out')
                p=self.compile(src,dst,'x86_64')
                self.assertNotEqual(p.returncode,0); self.assertIn(reason,p.stderr); self.assertFalse(dst.exists())
    def test_runtime_stack_rejections(self):
        for fixture,reason in [('stack_uninitialized',b'undefined synthetic stack read'),('stack_underflow',b'synthetic stack bounds fault'),('return_mismatch',b'return continuation mismatch')]:
            src=self.build(fixture)
            for target in MACHINES:
                with self.subTest(fixture=fixture,target=target):
                    emu=None if target==HOST else shutil.which('qemu-'+target)
                    if target!=HOST and emu is None: continue
                    try: compiler_for(target)
                    except RuntimeError: continue
                    dst=self.work/(fixture+'-'+target)
                    p=self.compile(src,dst,target); self.assertEqual(p.returncode,0,p.stderr)
                    p=run(([emu] if emu else [])+[dst]); self.assertEqual(p.returncode,125); self.assertIn(reason,p.stderr)
    def test_output_not_overwritten(self):
        src=self.build('exit42'); dst=self.work/'existing'; dst.write_bytes(b'keep me'); p=self.compile(src,dst,'x86_64'); self.assertNotEqual(p.returncode,0); self.assertEqual(dst.read_bytes(),b'keep me')

if __name__=='__main__': unittest.main()
