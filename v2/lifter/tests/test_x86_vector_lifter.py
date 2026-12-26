"""Real owned legacy SSE2 instructions and conservative rejection cases."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_W,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

EXIT='31ff b83c000000 0f05'
def image(code,*segments):
    payload=bytes.fromhex(code+' '+EXIT)
    return ElfImage(0x1000,(Segment(0x1000,payload,len(payload),PF_R|PF_X),)+segments)

class VectorLifterTests(unittest.TestCase):
    def test_scalar_default_and_exact_vector_form(self):
        p=image('b8a7000000 660f6ec0 660f60c0 f20f70c000 660f70c000')
        with self.assertRaises(Unsupported):lift_image(p)
        lifted=lift_image(p,allow_vector=True)
        kinds={type(op) for b in lifted.blocks for op in b.effects}
        self.assertTrue({ir.VMovD,ir.VUnpackLo8,ir.VShuffleLo16,ir.VShuffle32,ir.VReadReg,ir.VWriteReg}<=kinds)
        self.assertEqual(ir_eval(lifted).status,0)
        self.assertFalse(ir.has_vector_ir(lift_image(image(''),allow_vector=True)))
        with self.assertRaises(Unsupported):lift_image(p,dynamic_calls=True,allow_vector=True)
    def test_reject_unmodeled_forms(self):
        for code in ('660fef00',       # PXOR memory source excluded
                     'c5f96ec0',       # VMOVD
                     '66480f6ec0',     # MOVQ, not MOVD
                     '660f6e00',       # MOVD memory source
                     '660f7ec0',       # MOVD reverse direction
                     '660f6000',       # PUNPCKLBW memory source
                     '660f700000',     # PSHUFD memory source
                     'f30f6fc0',       # MOVDQU register copy excluded
                     'f3660f6fc0',     # conflicting mandatory prefixes
                     'f3f30f6f00',     # duplicate mandatory prefix
                     '67f30f6f00',     # address-size override
                     '64f30f6f00'):    # FS override
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image('b801000000 660f6ec0 '+code),allow_vector=True)
    def test_undefined_and_join(self):
        for code in ('660f60c0','f20f70c100',
                     '31c0 7404 660f6ec0 660f60c0'):
            with self.subTest(code=code),self.assertRaisesRegex(Unsupported,'undefined guest vector'):
                lift_image(image(code),allow_vector=True)
    def test_checked_vector_store_bounds(self):
        # 16-byte store to a fixed declared 15-byte/readonly mapping.
        code='b801000000 660f6ec0 bf00300000 f30f7f07'
        for size,flags in ((15,PF_R|PF_W),(16,PF_R)):
            with self.subTest(size=size,flags=flags):
                p=lift_image(image(code,Segment(0x3000,b'',size,flags)),allow_vector=True)
                r=ir_eval(p)
                self.assertEqual(r.status,125);self.assertIsNotNone(r.fault)
                self.assertEqual(r.stdout,b'')
    def test_movdqa_aligned_memory_and_faults(self):
        for address in (0x3000,0x3001):
            # MOVD low dword -> aligned store -> aligned load -> exit.
            code=f'b801000000 660f6ec0 bf{address.to_bytes(4,"little").hex()} 660f7f07 660f6f0f'
            p=lift_image(image(code,Segment(0x3000,b'',32,PF_R|PF_W)),allow_vector=True)
            ops=[op for b in p.blocks for op in b.effects if isinstance(op,(ir.VLoad,ir.VStore))]
            self.assertEqual([op.alignment for op in ops],[16,16])
            r=ir_eval(p)
            if address%16:
                self.assertEqual(r.status,125);self.assertIn('alignment',r.fault)
            else:self.assertEqual((r.status,r.fault),(0,None))
        p=lift_image(image('bf01300000 660f6f0f',Segment(0x3000,b'X'*32,32,PF_R)),allow_vector=True)
        r=ir_eval(p);self.assertEqual(r.status,125);self.assertIn('alignment',r.fault)
        for code in ('660f6fc0','660f7fc0','66660f6f07','66480f6f07','c5f96f07','64660f6f07','67660f6f07'):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image('bf00300000 b801000000 660f6ec0 '+code),allow_vector=True)
        with self.assertRaisesRegex(Unsupported,'undefined guest vector'):
            lift_image(image('bf00300000 660f7f07'),allow_vector=True)

    def test_native_owned_movdqa(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        source_text="""\
.global _start
.text
_start:
    mov $0xaabbccdd,%eax
    movd %eax,%xmm0
    lea buffer+112(%rip),%r9
    movdqa %xmm0,-112(%r9)
    movdqa -112(%r9),%xmm8
    movdqa %xmm8,-96(%r9)
    lea buffer(%rip),%rsi
    mov $32,%edx
    mov $1,%eax
    mov $1,%edi
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
.bss
.balign 16
buffer:
    .zero 32
.section .note.GNU-stack,"",@progbits
"""
        with tempfile.TemporaryDirectory() as td:
            src,obj,elf=(Path(td)/name for name in ('fixture.S','fixture.o','owned-dqa'))
            src.write_text(source_text)
            for command in (['as','--64','-o',str(obj),str(src)],
                    ['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(command,capture_output=True,check=True,timeout=30)
            img=load_supported_elf(elf)
            with self.assertRaises(Unsupported):lift_image(img)
            result=ir_eval(lift_image(img,allow_vector=True))
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            expected=(bytes.fromhex('ddccbbaa')+bytes(12))*2
            self.assertEqual((native.returncode,native.stdout,native.stderr),(0,expected,b''))
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(0,expected,b'',None))

    def test_native_owned_fill(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        source=Path(__file__).parent/'fixtures'/'x86_vector_fill.S'
        with tempfile.TemporaryDirectory() as td:
            obj=Path(td)/'vector.o';elf=Path(td)/'owned-vector'
            for command in (['as','--64','-o',str(obj),str(source)],
                    ['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(command,capture_output=True,check=True,timeout=30)
            image=load_supported_elf(elf)
            with self.assertRaises(Unsupported):lift_image(image)
            p=lift_image(image,allow_vector=True)
            result=ir_eval(p)
            self.assertIsNone(result.fault)
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            expected=b'\0'+b'\xa7'*32+b'\0'
            self.assertEqual((native.returncode,native.stdout,native.stderr),(0,expected,b''))
            self.assertEqual((result.status,result.stdout,result.stderr),(native.returncode,native.stdout,native.stderr))
            from chimera.__main__ import translate,verify_target
            for target in ('x86_64','aarch64','riscv64'):
                emu=[] if target=='x86_64' else [shutil.which('qemu-'+target)]
                self.assertTrue(not emu or emu[0],f'{target} oracle required')
                dst=Path(td)/target
                translate(elf,dst,target,allow_vector=True);verify_target(dst,target)
                actual=subprocess.run([*emu,str(dst)],capture_output=True,check=False,timeout=10)
                self.assertEqual((actual.returncode,actual.stdout,actual.stderr),(native.returncode,native.stdout,native.stderr))
            with self.assertRaises(ValueError):translate(elf,Path(td)/'no-proof','x86_64',allow_vector=True,opt_verify=True)
            import sys,json
            from chimera.dbt import execute as dbt_execute
            for shared in (False,True):
                j=dbt_execute(p,allow_vectors=True,shared_engine=shared)
                self.assertEqual((j.status,j.stdout,j.stderr),(native.returncode,native.stdout,native.stderr))
            cli=[sys.executable,'-m','chimera']
            for backend in ('aot','dbt'):
                tail=[str(elf),'--backend',backend]
                plan=subprocess.run([*cli,'plan',*tail,'--allow-vector'],capture_output=True,timeout=30)
                self.assertEqual(plan.returncode,0,plan.stderr);self.assertTrue(json.loads(plan.stdout)['allow_vector'])
                default=subprocess.run([*cli,'plan',*tail],capture_output=True,timeout=30);self.assertEqual(default.returncode,1)
                actual=subprocess.run([*cli,'run',*tail,'--allow-vector','--trust-input',*(['--shared-engine'] if backend=='dbt' else [])],capture_output=True,timeout=30)
                self.assertEqual((actual.returncode,actual.stdout,actual.stderr),(native.returncode,native.stdout,native.stderr))

if __name__=='__main__':unittest.main()
