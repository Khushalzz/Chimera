"""Explicit static Linux runtime admission for owned bootstraps only."""
import platform,shutil,subprocess,tempfile,unittest
from pathlib import Path
from chimera.elf import ElfImage,Segment,PF_R,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera import dbt

def image(hexcode):
    data=bytes.fromhex(hexcode+' 31ff b83c000000 0f05')
    return ElfImage(0x1000,(Segment(0x1000,data,len(data),PF_R|PF_X),))
class LinuxRuntimeLifterTests(unittest.TestCase):
    def test_default_and_invalid_syscalls_reject(self):
        cases=('b809000000 0f05','b89e000000 0f05','b8da000000 0f05','64488b042500000000')
        for code in cases:
            with self.subTest(code=code),self.assertRaises(Unsupported):lift_image(image(code))
        for code in ('b80a000000 0f05','4889e0 0f05','31ff b809000000 0f05','31ff b89e000000 0f05','b8da000000 0f05'):
            with self.subTest(code=code),self.assertRaises(Unsupported):lift_image(image(code),allow_linux_runtime=True)
        with self.assertRaises(Unsupported):lift_image(image(''),allow_linux_runtime=True,dynamic_calls=True)
    def test_fs_exact_signed_displacements_and_width(self):
        for width,code in ((8,'648a0425'),(16,'64668b0425'),(32,'648b0425'),(64,'644c8b0425')):
            for offset in (-8,0,0x7fffffff,-0x80000000):
                with self.subTest(width=width,offset=offset):
                    p=lift_image(image(code+offset.to_bytes(4,'little',signed=True).hex()),allow_linux_runtime=True)
                    ops=[op for b in p.blocks for op in b.effects if isinstance(op,ir.FSLoad)]
                    self.assertEqual([(op.out.ty,op.disp) for op in ops],[(width,offset)])
                    result=ir_eval(p)
                    self.assertEqual(result.status,125);self.assertIsNotNone(result.fault)
        for code in ('65488b042500000000','64488b00','64488b044800000000','644889042500000000',
                     '6464488b042500000000','6764488b042500000000','64488b0500000000','644a8b042500000000'):
            with self.subTest(code=code),self.assertRaises(Unsupported):lift_image(image(code),allow_linux_runtime=True)
    def test_clobbers_and_native_owned_fixture(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        source=Path(__file__).parent/'fixtures'/'linux_runtime_owned.S'
        with tempfile.TemporaryDirectory() as td:
            obj=Path(td)/'owned.o';elf=Path(td)/'owned-linux-runtime'
            for cmd in (['as','--64','-o',obj,source],
                        ['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
                subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
            img=load_supported_elf(elf)
            with self.assertRaises(Unsupported):lift_image(img)
            p=lift_image(img,allow_linux_runtime=True)
            self.assertTrue(p.linux_runtime)
            expected={'mmap_anon':('rdi','rsi','rdx','r10','r8','r9'),
                      'arch_prctl':('rdi','rsi'),'set_tid_address':('rdi',)}
            terms=[]
            for b in p.blocks:
                t=b.terminator
                if not isinstance(t,ir.Syscall):continue
                terms.append(t.service)
                defs={op.out.id:op.reg for op in b.effects if isinstance(op,ir.ReadReg)}
                self.assertEqual(tuple(defs[a.id] for a in t.args),expected[t.service])
                self.assertEqual(t.result_reg,'rax')
                self.assertEqual(t.set_regs,(('rcx',ir.Const(t.next.pc,64)),))
                self.assertEqual(t.undef_regs,('r11',));self.assertEqual(t.undef_flags,ir.FLAGS)
            self.assertCountEqual(terms,('mmap_anon','arch_prctl','arch_prctl','set_tid_address'))
            # Native execution here is only the self-authored original fixture in its
            # own process. Reference execution does not call host TLS/mmap services.
            result=ir_eval(p)
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(42,b'',b'',None))
            with self.assertRaises(dbt.DBTUnsupported):dbt.admit(p)
            from chimera.__main__ import translate,verify_target
            import sys,json
            for shared in (False,True):
                j=dbt.execute(p,allow_linux_runtime=True,shared_engine=shared)
                self.assertEqual((j.status,j.stdout,j.stderr,j.fault),(42,b'',b'',None))
            for target in ('x86_64','aarch64','riscv64'):
                emu=[] if target=='x86_64' else [shutil.which('qemu-'+target)]
                self.assertTrue(not emu or emu[0],f'{target} execution oracle required')
                dst=Path(td)/target;translate(elf,dst,target,allow_linux_runtime=True);verify_target(dst,target)
                q=subprocess.run([*emu,str(dst)],capture_output=True,timeout=10)
                self.assertEqual((q.returncode,q.stdout,q.stderr),(42,b'',b''))
            cli=[sys.executable,'-m','chimera']
            for backend in ('aot','dbt'):
                tail=[str(elf),'--backend',backend];plan=subprocess.run([*cli,'plan',*tail,'--linux-runtime'],capture_output=True,timeout=30)
                self.assertEqual(plan.returncode,0,plan.stderr);self.assertTrue(json.loads(plan.stdout)['linux_runtime'])
                default=subprocess.run([*cli,'plan',*tail],capture_output=True,timeout=30);self.assertEqual(default.returncode,1)
                run=subprocess.run([*cli,'run',*tail,'--linux-runtime','--trust-input'],capture_output=True,timeout=30)
                self.assertEqual((run.returncode,run.stdout,run.stderr),(42,b'',b''))
if __name__=='__main__':unittest.main()
