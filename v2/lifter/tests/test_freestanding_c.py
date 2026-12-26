"""Native/GCC-generated, owned freestanding C sanity and cross-target parity."""
import platform,shutil,subprocess,tempfile,unittest
from pathlib import Path
from chimera.__main__ import translate,verify_target
from chimera.elf import load_elf
from chimera.x86_lifter import lift_x86_image,lift_x86_dynamic,Unsupported
from chimera.ir.reference import ir_eval
from chimera.ir.optimize import optimize_verified
from chimera.verify.smt import verify_equivalent
FIX=Path(__file__).parent/'fixtures'
FLAGS=['-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector','-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-optimize-sibling-calls']
def run(cmd):return subprocess.run([str(x) for x in cmd],capture_output=True,timeout=240)
class FreestandingTests(unittest.TestCase):
    def setUp(self):
        if platform.machine() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('gcc','as','ld')):self.skipTest('x86 Linux GCC/binutils required')
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.d=Path(self.t.name)
        p=run(['as','--64','-o',self.d/'entry.o',FIX/'c_entry.S']);self.assertEqual(p.returncode,0,p.stderr)
    def build(self,name,o):
        obj=self.d/f'{name}-{o}.o';exe=self.d/f'{name}-{o}'
        p=run(['gcc','-c','-O'+str(o),*FLAGS,FIX/f'c_{name}.c','-o',obj]);self.assertEqual(p.returncode,0,p.stderr)
        p=run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',exe,self.d/'entry.o',obj]);self.assertEqual(p.returncode,0,p.stderr)
        r=run([exe]);self.assertEqual((r.returncode,r.stdout,r.stderr),(42,b'',b''));return exe
    def test_real_c_matrix(self):
        qemus={x:shutil.which('qemu-'+x) for x in ('aarch64','riscv64')}
        if not all(qemus.values()):self.skipTest('cross-target QEMU-user required')
        for n in ('crc32','sort','bits'):
            for o in (1,2):
                src=self.build(n,o);ir=lift_x86_image(load_elf(src))
                r=ir_eval(ir);self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(42,b'',b'',None))
                proof=optimize_verified(ir,verify_equivalent,exit_live_flags=())
                status={rec.key:rec.status for rec in proof.records}
                for a,b in zip(ir.blocks,proof.program.blocks):
                    if a!=b:self.assertEqual(status[a.key],'PROVEN_EQUIVALENT')
                self.assertEqual(ir_eval(proof.program).status,42)
                for target in ('x86_64','aarch64','riscv64'):
                    with self.subTest(n=n,o=o,target=target):
                        for opt in (False,True):
                            dest=self.d/f'{n}-{o}-{target}-{opt}';translate(src,dest,target,opt_verify=opt);verify_target(dest,target)
                            r=run(([qemus[target]] if target in qemus else [])+[dest]);self.assertEqual((r.returncode,r.stdout,r.stderr),(42,b'',b''))
    def test_dynamic_checked_recursive_fib(self):
        qemus={x:shutil.which('qemu-'+x) for x in ('aarch64','riscv64')}
        if not all(qemus.values()):self.skipTest('cross-target QEMU-user required')
        for o in (1,2):
            src=self.build('fib_recursive',o);program=lift_x86_dynamic(load_elf(src))
            r=ir_eval(program);self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(42,b'',b'',None))
            proof=optimize_verified(program,verify_equivalent,exit_live_flags=())
            status={rec.key:rec.status for rec in proof.records}
            for a,b in zip(program.blocks,proof.program.blocks):
                if a!=b:self.assertEqual(status[a.key],'PROVEN_EQUIVALENT')
            for target in ('x86_64','aarch64','riscv64'):
                for opt in (False,True):
                    dest=self.d/f'fib-{o}-{target}-{opt}';translate(src,dest,target,opt_verify=opt,dynamic_calls=True)
                    verify_target(dest,target);r=run(([qemus[target]] if target in qemus else [])+[dest])
                    self.assertEqual((r.returncode,r.stdout,r.stderr),(42,b'',b''))
    def test_dynamic_bad_return_and_budget(self):
        for name,reason in [('return_mismatch','dynamic return continuation mismatch'),('dynamic_recursive_budget','dynamic call depth limit')]:
            with self.subTest(name=name):
                obj=self.d/(name+'.o');src=self.d/name
                p=run(['as','--64','-o',obj,FIX/(name+'.S')]);self.assertEqual(p.returncode,0,p.stderr)
                p=run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',src,obj]);self.assertEqual(p.returncode,0,p.stderr)
                r=ir_eval(lift_x86_dynamic(load_elf(src)));self.assertEqual(r.status,125);self.assertIn(reason,r.fault)
                dest=self.d/(name+'-out');translate(src,dest,'x86_64',dynamic_calls=True)
                p=run([dest]);self.assertEqual(p.returncode,125);self.assertIn(reason.encode(),p.stderr)
    def test_infinite_and_recursive_rejection(self):
        for o in (1,2):
            src=self.build('fib_recursive',o)
            with self.assertRaisesRegex(Unsupported,'static call depth'):lift_x86_image(load_elf(src))
    def test_partial_and_signed_conditional_fixture(self):
        elf=self.d/'flags';obj=self.d/'flags.o'
        p=run(['as','--64','-o',obj,FIX/'flags_partial.S']);self.assertEqual(p.returncode,0,p.stderr)
        p=run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]);self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(run([elf]).returncode,42)
        self.assertEqual(ir_eval(lift_x86_image(load_elf(elf))).status,42)
        out=self.d/'flags-native';translate(elf,out,'x86_64');self.assertEqual(run([out]).returncode,42)
if __name__=='__main__':unittest.main()
