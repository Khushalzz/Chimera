"""Owned legacy SSE XORPS zero idiom: undefined prior value, preserved flags."""
import platform, shutil, subprocess, tempfile, unittest
from pathlib import Path
from chimera import dbt
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for, verify_target
from test_x86_vector_lifter import image

class XorpsTests(unittest.TestCase):
    def test_definition_without_prior_read(self):
        for code in ('0f57c0', '450f57ff'):
            with self.subTest(code=code):
                with self.assertRaises(Unsupported):
                    lift_image(image(code))
                p = lift_image(image(code), allow_vector=True)
                ops = [op for block in p.blocks for op in block.effects]
                self.assertFalse(any(isinstance(op, ir.VReadReg) for op in ops))
                consts = [op for op in ops if isinstance(op, ir.VConst)]
                self.assertEqual(len(consts),1)
                self.assertEqual(consts[0].data, bytes(16))
                self.assertFalse(any(isinstance(op,ir.VXor) for op in ops))
                self.assertEqual(ir_eval(p).status, 0)
        for code in ('0f57c1',
                     'b801000000 660f6ec0 0f57c1',
                     'b801000000 660f6ec8 0f57c1',
                     '0f5700', 'c5f857c0', '660f57c0','f30f57c0','67660f57c0','480f57c0'):
            with self.subTest(code=code), self.assertRaises(Unsupported):
                lift_image(image(code), allow_vector=True)

    def test_distinct_defined_operands(self):
        p=lift_image(image('b801000000 660f6ec0 660f6ec8 0f57c1'),allow_vector=True)
        self.assertTrue(any(isinstance(op,ir.VXor) for block in p.blocks for op in block.effects))
        self.assertEqual(ir_eval(p).status,0)

    def test_native_reference_dbt_and_three_aot_targets(self):
        if platform.system() != 'Linux' or platform.machine().lower() not in ('x86_64', 'amd64') or not all(shutil.which(x) for x in ('as', 'ld')):
            self.skipTest('native Linux x86 binutils required')
        available, why = dbt.backend_status()
        if not available:
            self.skipTest(why)
        asm = '''.global _start
.text
_start:
    xor %eax,%eax
    cmp $1,%eax
    xorps %xmm0,%xmm0
    je bad
    jae bad
    movdqu %xmm0,out(%rip)
    cmp %eax,%eax
    xorps %xmm15,%xmm15
    jne bad
    jb bad
    movdqu %xmm15,out+16(%rip)
    movdqu input(%rip),%xmm0
    movdqu input+16(%rip),%xmm15
    cmp $1,%eax
    xorps %xmm15,%xmm0
    je bad
    jae bad
    movdqu %xmm0,out+32(%rip)
    lea out(%rip),%rsi
    mov $48,%edx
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
out:
    .fill 48,1,0xa5
.section .note.GNU-stack,"",@progbits
'''
        expected = (0, bytes(32)+bytes(x^y for x,y in zip(range(16),range(5,21))), b'')
        with tempfile.TemporaryDirectory() as td:
            src,obj,elf,c = (Path(td)/n for n in ('zero.S','zero.o','zero','zero.c'))
            src.write_text(asm)
            for cmd in (['as','--64','-o',str(obj),str(src)], ['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(cmd,capture_output=True,check=True,timeout=30)
            native = subprocess.run([str(elf)],capture_output=True,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),expected)
            p = lift_image(load_supported_elf(elf),allow_vector=True)
            for result in (ir_eval(p), dbt.execute(p,allow_vectors=True,shared_engine=False), dbt.execute(p,allow_vectors=True,shared_engine=True)):
                self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(*expected,None))
            c.write_text(emit_c(p))
            for target,oracle in (('x86_64',None),('aarch64','qemu-aarch64'),('riscv64','qemu-riscv64')):
                with self.subTest(target=target):
                    if oracle and not shutil.which(oracle):
                        self.skipTest(f'{oracle} required')
                    try:
                        cc = compiler_for(target)
                    except RuntimeError as exc:
                        self.skipTest(str(exc))
                    output = Path(td)/('zero-'+target)
                    subprocess.run([*cc,'-std=c11','-O2','-static',str(c),'-o',str(output)],capture_output=True,check=True,timeout=180)
                    verify_target(output,target)
                    result = subprocess.run(([oracle] if oracle else [])+[str(output)],capture_output=True,timeout=10)
                    self.assertEqual((result.returncode,result.stdout,result.stderr),expected)
