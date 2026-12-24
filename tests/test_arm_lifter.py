import struct,tempfile,unittest,subprocess,shutil,platform
from pathlib import Path
from chimera.elf import ElfImage,Segment,PF_R,PF_X,load_arm_elf,load_elf
from chimera.arm_lifter import lift_arm_image,lower,Facts
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for,translate,verify_target
BASE=0x400000;RET=0xd65f03c0;SVC=0xd4000001;EXIT=0xd2800ba8
FIXTURES=Path(__file__).parent/'fixtures'
def raw(*words):return struct.pack('<'+'I'*len(words),*words)
def image(*words,entry=BASE):
    data=raw(*words);return ElfImage(entry,(Segment(BASE,data,len(data),PF_R|PF_X),),183)
def run(args):return subprocess.run([str(a) for a in args],capture_output=True,timeout=240)
class ArmTests(unittest.TestCase):
    def test_exit(self):
        p=lift_arm_image(image(0xd2800540,EXIT,SVC));r=ir_eval(p)
        self.assertEqual(r.status,42);self.assertIsNone(r.fault)
    def test_link_call_return(self):
        p=lift_arm_image(image(0xd2800500,0x94000003,EXIT,SVC,0x91000800,RET))
        self.assertTrue(any(type(b.terminator) is ir.LinkCall for b in p.blocks));self.assertTrue(any(type(b.terminator) is ir.LinkRet for b in p.blocks))
        self.assertIsNone(p.stack);self.assertEqual(ir_eval(p).status,42);self.assertNotIn('guest_push64',emit_c(p))
    def test_bad_link_return(self):
        p=lift_arm_image(image(0xd2800500,0x94000003,EXIT,SVC,0xd280001e,RET))
        r=ir_eval(p);self.assertEqual(r.status,125);self.assertIn('return continuation mismatch',r.fault)
    def test_borrow_carry_inversion(self):
        b,*_=lower(0xf100043f,BASE,(),Facts(frozenset({'x1'})))
        inv=next(op for op in b.effects if type(op) is ir.BoolNot)
        cf=next(op for op in b.effects if type(op) is ir.WriteFlag and op.name=='CF')
        self.assertEqual(cf.src,inv.out)
        self.assertEqual(inv.src,dict(next(op for op in b.effects if type(op) is ir.Alu).flags)['borrow'])
    def test_reject(self):
        for guest in [image(RET),image(0x94000000),image(0xd61f0000),image(0x8b010400,EXIT,SVC),image(0xd10023ff,EXIT,SVC),image(0xd2800008,SVC),image(0x8b090000,EXIT,SVC),image(RET,entry=BASE+1),image(0xd2800540,EXIT)]:
            with self.subTest(guest=guest),self.assertRaises(ValueError):lift_arm_image(guest)
    def test_arm_elf_header(self):
        payload=raw(0xd2800540,EXIT,SVC)
        def make(machine=183,entry=BASE):
            ident=b'\x7fELF\x02\x01\x01'+bytes(9)
            eh=struct.pack('<16sHHIQQQIHHHHHH',ident,2,machine,1,entry,64,0,0,64,56,1,0,0,0)
            ph=struct.pack('<IIQQQQQQ',1,PF_R|PF_X,0x200,BASE,0,len(payload),len(payload),1)
            return (eh+ph).ljust(0x200,b'\0')+payload
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'tiny.elf';f.write_bytes(make())
            self.assertEqual(ir_eval(lift_arm_image(load_arm_elf(f))).status,42)
            with self.assertRaises(ValueError):load_elf(f)
            f.write_bytes(make(entry=BASE+1))
            with self.assertRaises(ValueError):load_arm_elf(f)
            f.write_bytes(make(machine=62))
            with self.assertRaises(ValueError):load_arm_elf(f)
    def test_real_arm_to_x86_and_rv(self):
        if platform.machine() not in ('x86_64','amd64'):self.skipTest('x86-64 host required')
        qemu=shutil.which('qemu-aarch64');rv=shutil.which('qemu-riscv64')
        if not qemu or not rv:self.skipTest('original/cross target QEMU-user missing')
        cc=compiler_for('aarch64')
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            for name,ret,out in [('exit',42,b''),('width',42,b''),('loop',15,b''),('memory',42,b''),('write',42,b'ARM\n'),('nested',42,b'')]:
                src=d/('arm-'+name)
                p=run([*cc,'-nostdlib','-static','-no-pie',f'-Wl,-T,{FIXTURES/"arm_layout.ld"},--build-id=none,-s,-e,_start',FIXTURES/f'arm_{name}.S','-o',src]);self.assertEqual(p.returncode,0,p.stderr)
                verify_target(src,'aarch64')
                native=run([qemu,src]);self.assertEqual((native.returncode,native.stdout,native.stderr),(ret,out,b''))
                r=ir_eval(lift_arm_image(load_arm_elf(src)));self.assertEqual((r.status,r.stdout,r.stderr),(ret,out,b''))
                for target in ('x86_64','riscv64'):
                    with self.subTest(fixture=name,target=target):
                        dest=d/(name+'-'+target);translate(src,dest,target);verify_target(dest,target)
                        p=run(([rv] if target=='riscv64' else [])+[dest]);self.assertEqual((p.returncode,p.stdout,p.stderr),(ret,out,b''))
if __name__=='__main__':unittest.main()
