"""Owned legacy PAND/POR register-only differential checks."""
import os,platform,shutil,subprocess,tempfile,unittest
from pathlib import Path
from chimera import dbt
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for,verify_target
from test_x86_vector_lifter import image

class OwnedPAndPOr(unittest.TestCase):
    def test_strict_admission(self):
        for opcode,kind in (('db',ir.VAnd),('eb',ir.VOr)):
            code='b801000000 660f6ec0 660f6ec8 660f'+opcode+'c1'
            with self.assertRaises(Unsupported):lift_image(image(code))
            p=lift_image(image(code),allow_vector=True)
            self.assertTrue(any(type(x) is kind for b in p.blocks for x in b.effects))
            for bad in ('660f'+opcode+'c1','660f'+opcode+'c0',
                        'b801000000 660f6ec0 660f'+opcode+'c1',
                        'b801000000 660f6ec8 660f'+opcode+'c1',
                        '660f'+opcode+'00','c5f9'+opcode+'c0',
                        '66660f'+opcode+'c0','0f'+opcode+'c0'):
                with self.subTest(bad=bad),self.assertRaises(Unsupported):
                    lift_image(image(bad),allow_vector=True)

    def test_native_reference_dbt_aot(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native Linux x86 binutils required')
        available,why=dbt.backend_status()
        if not available:self.skipTest(why)
        asm=""".global _start
.text
_start:
    movdqu input(%rip),%xmm0
    movdqu input+16(%rip),%xmm8
    xor %eax,%eax
    cmp $1,%eax
    pand %xmm8,%xmm0
    je bad
    jae bad
    movdqu %xmm0,out(%rip)
    movdqu input(%rip),%xmm0
    cmp %eax,%eax
    por %xmm0,%xmm8
    jne bad
    jb bad
    movdqu %xmm8,out+16(%rip)
    lea out(%rip),%rsi
    mov $32,%edx
    mov $1,%eax
    mov $1,%edi
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
bad:
    mov $99,%edi
    mov $60,%eax
    syscall
.data
input:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .byte 5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20
.bss
out:
    .zero 32
.section .note.GNU-stack,"",@progbits
"""
        expected=bytes(a&b for a,b in zip(range(16),range(5,21)))+bytes(a|b for a,b in zip(range(16),range(5,21)))
        with tempfile.TemporaryDirectory() as td:
            src,obj,elf,c,exe=(Path(td)/n for n in ('owned.S','owned.o','owned','new.c','new'))
            src.write_text(asm)
            for cmd in (['as','--64','-o',str(obj),str(src)],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(cmd,capture_output=True,check=True,timeout=30)
            native=subprocess.run([str(elf)],capture_output=True,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(0,expected,b''))
            p=lift_image(load_supported_elf(elf),allow_vector=True)
            ref=ir_eval(p)
            self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(0,expected,b'',None))
            for shared in (False,True):
                r=dbt.execute(p,allow_vectors=True,shared_engine=shared)
                self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(0,expected,b'',None))
            c.write_text(emit_c(p))
            for target,oracle in (('x86_64',None),('aarch64','qemu-aarch64'),('riscv64','qemu-riscv64')):
                with self.subTest(target=target):
                    if oracle and not shutil.which(oracle):self.skipTest(f'{oracle} required')
                    try:cc=compiler_for(target)
                    except RuntimeError as e:self.skipTest(str(e))
                    output=exe.with_name('new-'+target)
                    subprocess.run([*cc,'-std=c11','-O2','-static',str(c),'-o',str(output)],capture_output=True,check=True,timeout=180)
                    verify_target(output,target)
                    r=subprocess.run(([oracle] if oracle else [])+[str(output)],capture_output=True,timeout=10)
                    self.assertEqual((r.returncode,r.stdout,r.stderr),(0,expected,b''))
