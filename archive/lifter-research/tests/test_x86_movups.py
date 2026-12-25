"""Opt-in MOVUPS: raw bytes, not floating-point operations."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_W,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

def image(code,*segments):
    data=bytes.fromhex(code+' 31ff b83c000000 0f05')
    return ElfImage(0x1000,(Segment(0x1000,data,len(data),PF_R|PF_X),)+segments)
class MovupsTests(unittest.TestCase):
    def test_exact_opt_in_and_checked_width(self):
        data=Segment(0x3000,bytes(range(32)),32,PF_R|PF_W)
        img=image('bf01300000 0f1007 0f1107',data)
        with self.assertRaises(Unsupported):lift_image(img)
        p=lift_image(img,allow_vector=True)
        ops=[op for b in p.blocks for op in b.effects if type(op) in (ir.VLoad,ir.VStore)]
        self.assertEqual([op.alignment for op in ops],[1,1])
        self.assertIsNone(ir_eval(p).fault)
        for code,seg in (('bf11300000 0f1007',data),
                         ('bf01300000 b801000000 660f6ec0 0f1107',Segment(0x3000,bytes(32),32,PF_R))):
            r=ir_eval(lift_image(image(code,seg),allow_vector=True))
            self.assertEqual(r.status,125);self.assertIsNotNone(r.fault)
    def test_reject_unmodeled_encodings(self):
        for code in ('0f10c0','0f11c0','f30f1007','f20f1007','660f1007','c5f81007','480f1007','640f1007','670f1007'):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image('bf00300000 b801000000 660f6ec0 '+code),allow_vector=True)
        with self.assertRaisesRegex(Unsupported,'undefined guest vector'):
            lift_image(image('bf00300000 0f1107'),allow_vector=True)
    def test_native_owned_raw_copy(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        source_text="""\
.global _start
.text
_start:
    xor %eax,%eax
    cmp %eax,%eax
    lea source+1(%rip),%rsi
    movups (%rsi),%xmm0
    lea dest(%rip),%rdi
    movups %xmm0,1(%rdi)
    movups 1(%rdi),%xmm8
    movups %xmm8,17(%rdi)
    jne fail
    mov %rdi,%rsi
    mov $34,%edx
    mov $1,%eax
    mov $1,%edi
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
fail:
    mov $99,%edi
    mov $60,%eax
    syscall
.section .rodata
source:
    .byte 0
    .byte 0xff,0xff,0xff,0x7f,0x80,0,0,0x80,0x11,0x22,0x33,0x44,0x99,0xaa,0xbb,0xcc
.bss
dest:
    .zero 34
.section .note.GNU-stack,"",@progbits
"""
        with tempfile.TemporaryDirectory() as td:
            src,obj,elf=(Path(td)/name for name in ('fixture.S','fixture.o','owned-ups'))
            src.write_text(source_text)
            for cmd in (['as','--64','-o',obj,src],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
                subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
            img=load_supported_elf(elf)
            with self.assertRaises(Unsupported):lift_image(img)
            result=ir_eval(lift_image(img,allow_vector=True))
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            expected=b'\0'+bytes.fromhex('ffffff7f800000801122334499aabbcc')*2+b'\0'
            self.assertEqual((native.returncode,native.stdout,native.stderr),(0,expected,b''))
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(0,expected,b'',None))
if __name__=='__main__':unittest.main()
