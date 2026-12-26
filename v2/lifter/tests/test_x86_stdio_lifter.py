"""Exact static frontend mappings for the frozen virtual stdio services."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir

def image(hexcode):
    payload=bytes.fromhex(hexcode+' 31ff b83c000000 0f05')
    return ElfImage(0x1000,(Segment(0x1000,payload,len(payload),PF_R|PF_X),))
def mov_eax(value):return 'b8'+value.to_bytes(4,'little').hex()

class StdioLifterTests(unittest.TestCase):
    def test_exact_services_arg_order_clobbers_and_default(self):
        for number,service in ((7,'poll_stdio'),(2,'open_denied'),(16,'ioctl_nontty'),(20,'writev_stdio')):
            with self.subTest(number=number):
                img=image('bf01000000 be00200000 ba02000000 '+mov_eax(number)+' 0f05')
                with self.assertRaises(Unsupported):lift_image(img)
                p=lift_image(img,allow_linux_runtime=True)
                calls=[b for b in p.blocks if type(b.terminator) is ir.Syscall]
                self.assertEqual(len(calls),1);b=calls[0];t=b.terminator
                self.assertEqual(t.service,service)
                reads={op.out.id:op.reg for op in b.effects if type(op) is ir.ReadReg}
                self.assertEqual(tuple(reads[x.id] for x in t.args),('rdi','rsi','rdx'))
                self.assertEqual(t.result_reg,'rax')
                self.assertEqual(t.set_regs,(('rcx',ir.Const(t.next.pc,64)),))
                self.assertEqual(t.undef_regs,('r11',));self.assertEqual(t.undef_flags,ir.FLAGS)
                with self.assertRaises(Unsupported):
                    lift_image(image('31ff be00200000 '+mov_eax(number)+' 0f05'),allow_linux_runtime=True)
    def test_exit_group_and_other_numbers(self):
        img=image('bf2a000000 '+mov_eax(231)+' 0f05')
        with self.assertRaises(Unsupported):lift_image(img)
        p=lift_image(img,allow_linux_runtime=True)
        exits=[b for b in p.blocks if type(b.terminator) is ir.Exit]
        self.assertEqual(len(exits),1)
        self.assertEqual(exits[0].effects,(ir.ReadReg(ir.Value(0,64),'rdi'),))
        self.assertNotIn(exits[0].key.pc+2,{b.key.pc for b in p.blocks})
        for code in ('31ff 31f6 31d2 '+mov_eax(3)+' 0f05','31ff 31f6 31d2 '+mov_eax(257)+' 0f05',
                     mov_eax(231)+' 0f05','31ff 31f6 31d2 '+mov_eax(7)+' 480f05'):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image(code),allow_linux_runtime=True)
    def test_owned_assembled_stdio_fixture(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        source=Path(__file__).parent/'fixtures'/'linux_stdio_owned.S'
        with tempfile.TemporaryDirectory() as td:
            obj=Path(td)/'stdio.o';elf=Path(td)/'owned-stdio'
            for cmd in (['as','--64','-o',obj,source],['ld','-m','elf_x86_64','-static','-s','--build-id=none','-o',elf,obj]):
                subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
            img=load_supported_elf(elf)
            with self.assertRaises(Unsupported):lift_image(img)
            p=lift_image(img,allow_linux_runtime=True)
            self.assertCountEqual([b.terminator.service for b in p.blocks if type(b.terminator) is ir.Syscall],
                                  ('poll_stdio','writev_stdio'))
            # Owned native original only; stdin/out/err poll observations are
            # intentionally ignored except for nonnegative result. Reference
            # parity is checked after the separate synthetic service implementation.
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'HELLO STDIO!\n',b''))
            from chimera.ir.reference import ir_eval
            from chimera.dbt import execute
            from chimera.__main__ import translate,verify_target
            r=ir_eval(p);self.assertEqual((r.status,r.stdout,r.stderr),(native.returncode,native.stdout,native.stderr))
            for shared in (False,True):
                j=execute(p,allow_linux_runtime=True,shared_engine=shared)
                self.assertEqual((j.status,j.stdout,j.stderr,j.fault),(r.status,r.stdout,r.stderr,r.fault))
            for target in ('x86_64','aarch64','riscv64'):
                emu=[] if target=='x86_64' else [shutil.which('qemu-'+target)]
                self.assertTrue(not emu or emu[0])
                dst=Path(td)/target;translate(elf,dst,target,allow_linux_runtime=True);verify_target(dst,target)
                a=subprocess.run([*emu,str(dst)],capture_output=True,timeout=10)
                self.assertEqual((a.returncode,a.stdout,a.stderr),(native.returncode,native.stdout,native.stderr))
if __name__=='__main__':unittest.main()
