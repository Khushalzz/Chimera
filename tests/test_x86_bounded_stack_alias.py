"""Owned bounded RSP alias facts: exact copies/LEA only."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Facts,Unsupported,STACK_SIZE
from chimera.ir.reference import ir_eval

class BoundedStackAliasTests(unittest.TestCase):
    def test_abstract_alias_lifecycle(self):
        f=Facts(frozenset({'rsp'}),track_constants=True).put('rbx',stack_alias=0)
        self.assertEqual(f.stack_alias('rbx'),0)
        saved=f.push_value(42)
        self.assertEqual(saved.stack_alias('rbx'),8)
        self.assertEqual(saved.pop_value()[1].stack_alias('rbx'),0)
        self.assertIsNone(saved.put('rbx',w=32).stack_alias('rbx'))
        self.assertIsNone(saved.put('rbx',w=8).stack_alias('rbx'))
        self.assertIsNone(saved.put('rsp').stack_alias('rbx'))
        self.assertIsNone(saved.forget('rsp').stack_alias('rbx'))
        self.assertIsNone(saved.put('rcx',stack_alias=STACK_SIZE+1).stack_alias('rcx'))
        self.assertIsNone(saved.join(saved.put('rbx',stack_alias=0)).stack_alias('rbx'))
        self.assertEqual(saved.join(saved).stack_alias('rbx'),8)
    def test_owned_disjoint_and_overlapping_aliases(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        asm="""\
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    push $0
    REPLACEME
    pop %rcx
    pop %rax
    mov $42,%edi
    syscall
.section .note.GNU-stack,"",@progbits
"""
        cases=(
            ('copy','mov %rsp,%rbx; movq $17,(%rbx)',True),
            ('lea-chain','lea 8(%rsp),%rbx; lea -8(%rbx),%r12; movq $17,(%r12)',True),
            ('shifted','mov %rsp,%rbx; sub $8,%rsp; movq $17,(%rbx); add $8,%rsp',True),
            ('overlap','lea 8(%rsp),%rbx; movb $0,(%rbx)',False),
            ('partial','mov %rsp,%rbx; mov $0,%bl; movq $17,(%rbx)',False),
            ('indexed','mov %rsp,%rbx; mov %rsp,%rdx; movq $17,(%rbx,%rdx)',False),
            ('unbounded','lea 0x100000(%rsp),%rbx; movq $17,(%rbx)',False),
            ('unknown-sp','mov %rsp,%rbx; mov %rsp,%rcx; mov %rcx,%rsp; movq $17,(%rbx)',False),
            ('general-arithmetic','mov %rsp,%rbx; add $0,%rbx; movq $17,(%rbx)',False))
        with tempfile.TemporaryDirectory() as td:
            for name,body,positive in cases:
                with self.subTest(name=name):
                    src,obj,elf=(Path(td)/(name+s) for s in ('.S','.o','.elf'))
                    src.write_text(asm.replace('REPLACEME',body))
                    for cmd in (['as','--64','-o',obj,src],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
                        subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
                    img=load_supported_elf(elf)
                    with self.assertRaises(Unsupported):lift_image(img)
                    if not positive:
                        with self.assertRaises(Unsupported):lift_image(img,allow_linux_runtime=True)
                        continue
                    p=lift_image(img,allow_linux_runtime=True);ref=ir_eval(p)
                    native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
                    self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
                    self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,b'',b'',None))
if __name__=='__main__':unittest.main()
