import struct,tempfile,unittest,subprocess,shutil,platform
from pathlib import Path
from chimera.elf import ElfImage,Segment,PF_R,PF_W,PF_X,load_arm_elf,load_elf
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
    def test_byte_memory_and_zero_extension(self):
        # mov x1,#0x500000 / mov x0,#0x1234 / strb/ldrb [x1,#1] /
        # cmp x0,#0x34 / b.ne fail / exit current value.
        payload=raw(0xd2a00a01,0xd2824680,0x39000420,0x39400420,0xf100d01f,
                    0x54000081,EXIT,SVC,0xd503201f,0xd2800c60,EXIT,SVC)
        guest=ElfImage(BASE,(Segment(BASE,payload,len(payload),PF_R|PF_X),
                            Segment(0x500000,b'\xaa\xbb\xcc\xdd',4,PF_R|PF_W)),183)
        p=lift_arm_image(guest);r=ir_eval(p);self.assertEqual(r.status,0x34);self.assertIsNone(r.fault)
        width8=[op for block in p.blocks for op in block.effects if type(op) is ir.Load and op.out.ty==8]
        self.assertEqual(len(width8),1)
        self.assertTrue(any(type(op) is ir.WriteReg and op.policy=='zero_extend' and op.src.ty==8 for block in p.blocks for op in block.effects))
    def test_unsigned_branches_use_carry(self):
        for start,branch in ((1,0x54000063),(3,0x54000062)): # LO vs HS after cmp w0,#2
            p=lift_arm_image(image(0x52800000+(start<<5),0x7100081f,branch,
                0x52800c60,0x14000002,0x52800540,EXIT,SVC))
            self.assertEqual(ir_eval(p).status,42)
        with self.assertRaises(ValueError):lower(0x54000062,BASE,(),Facts())
        with self.assertRaises(ValueError):lower(0x54000064,BASE,(),Facts(frozenset(),True))
    def test_byte_offset_upper_half_and_base_untouched(self):
        # Unsigned imm12 offsets 2048 and 4095 are positive, including high bit.
        # Data mapping is exactly 4096 bytes; a sign-extended address would fault.
        words=[
            0xd2a00a01,0xd2a00a02,              # x1=x2=0x500000
            0x52801000,0x39200020,              # movz w0,#128; strb w0,[x1,#2048]
            0xeb02003f,None,                    # cmp x1,x2; b.ne fail
            0x52801fe0,0x393ffc20,              # movz w0,#255; strb w0,[x1,#4095]
            0xeb02003f,None,                    # second store must also preserve x1
            0x92800003,0x39600023,              # movn x3,#0; ldrb w3,[x1,#2048]
            0xf102007f,None,                    # compare all 64 bits to 128
            0x92800000,0x397ffc20,              # movn x0,#0; ldrb w0,[x1,#4095]
            0xf103fc1f,None,                    # compare all 64 bits to 255
            0xd2800540,EXIT,SVC,
            0xd2800c60,EXIT,SVC,                # fail: status99
        ]
        fail_index=21
        for index,word in enumerate(words):
            if word is None:words[index]=0x54000001|((fail_index-index)<<5)
        payload=raw(*words)
        guest=ElfImage(BASE,(Segment(BASE,payload,len(payload),PF_R|PF_X),
                            Segment(0x500000,b'',4096,PF_R|PF_W)),183)
        r=ir_eval(lift_arm_image(guest))
        self.assertEqual((r.status,r.stdout,r.stderr),(42,b'',b''))
        self.assertIsNone(r.fault)
    def test_unsigned_hs_lo_equality_and_max(self):
        # B.HS uses C=1 even at equality; B.LO requires C=0. Check both
        # taken and untaken cases including maximum unsigned 32/64-bit values.
        for init,cmp,cond,expected in (
            (0x52800040,0x7100081f,2,42),      # w0=2, HS true
            (0x52800040,0x7100081f,3,99),      # equality LO false
            (0x52800020,0x7100081f,2,99),      # below HS false
            (0x12800000,0x7100081f,2,42),      # W0=UINT32_MAX HS true
            (0x12800000,0x7100081f,3,99),      # W0=UINT32_MAX LO false
            (0x92800000,0xf100081f,2,42),      # X0=UINT64_MAX HS true
            (0x92800000,0xf100081f,3,99),      # X0=UINT64_MAX LO false
        ):
            with self.subTest(init=hex(init),cond=cond):
                branch=0x54000060|cond
                p=lift_arm_image(image(init,cmp,branch,0x52800c60,0x14000002,0x52800540,EXIT,SVC))
                self.assertEqual(ir_eval(p).status,expected)
    def test_adds_carry_not_inverted(self):
        # ADDS w0,w0,#1 returns unsigned addition carry directly; CMP/SUBS
        # by contrast set C=NOT borrow (covered by the separate SUBS test).
        block,*_=lower(0x31000400,BASE,(),Facts(frozenset({'x0'})))
        alu=next(op for op in block.effects if type(op) is ir.Alu)
        cf=next(op for op in block.effects if type(op) is ir.WriteFlag and op.name=='CF')
        self.assertEqual(cf.src,dict(alu.flags)['carry'])
        self.assertFalse(any(type(op) is ir.BoolNot for op in block.effects))
        for init,cond,expected in (
            (0x12800000,2,42),(0x12800000,3,99), # max32 +1 sets C
            (0x52800000,2,99),(0x52800000,3,42), # 0+1 clears C
        ):
            with self.subTest(init=hex(init),cond=cond):
                p=lift_arm_image(image(init,0x31000400,0x54000060|cond,
                    0x52800c60,0x14000002,0x52800540,EXIT,SVC))
                self.assertEqual(ir_eval(p).status,expected)
    def test_other_byte_address_modes_rejected(self):
        for word in (0x39800020,0x38001c20,0x38626820): # signed load, preindex, register offset
            with self.subTest(word=hex(word)),self.assertRaises(ValueError):
                lower(word,BASE,(),Facts(frozenset({'x0','x1','x2'})))
        # Checked guest permissions must remain active for admitted STRB/LDRB.
        payload=raw(0xd2a00a01,0xd2800540,0x39000020,EXIT,SVC)
        guest=ElfImage(BASE,(Segment(BASE,payload,len(payload),PF_R|PF_X),
                            Segment(0x500000,b'\xaa',1,PF_R)),183)
        r=ir_eval(lift_arm_image(guest));self.assertEqual(r.status,125);self.assertIsNotNone(r.fault)
    def test_other_halfword_address_modes_rejected(self):
        for word in (0x79800020,0x78001c20,0x78626820):
            with self.subTest(word=hex(word)),self.assertRaises(ValueError):
                lower(word,BASE,(),Facts(frozenset({'x0','x1','x2'})))
        payload=raw(0xd2a00a01,0xd2800540,0x79000020,EXIT,SVC)
        for data,flags in ((b'\xaa',PF_R|PF_W),(b'\xaa\xbb',PF_R)):
            guest=ElfImage(BASE,(Segment(BASE,payload,len(payload),PF_R|PF_X),
                                Segment(0x500000,data,len(data),flags)),183)
            r=ir_eval(lift_arm_image(guest));self.assertEqual(r.status,125);self.assertIsNotNone(r.fault)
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
            for name,ret,out in [('exit',42,b''),('width',42,b''),('loop',15,b''),('memory',42,b''),('write',42,b'ARM\n'),('nested',42,b''),('halfword',42,b'\x34\x12\xef\xbe')]:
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
