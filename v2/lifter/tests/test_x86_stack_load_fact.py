"""Exact reload of previously push-proven stack qwords; no new store facts."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

class StackLoadFactTests(unittest.TestCase):
    def test_exact_reload_and_conservative_rejection(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        asm="""\
.global _start
.text
_start:
    REPLACEME
    mov $42,%edi
    syscall
.section .note.GNU-stack,"",@progbits
"""
        cases=(
            ('direct','push $60; xor %eax,%eax; mov (%rsp),%rax; add $8,%rsp',True),
            ('shifted','push $60; sub $8,%rsp; xor %eax,%eax; mov 8(%rsp),%rax; add $16,%rsp',True),
            ('alias','push $60; mov %rsp,%rbx; sub $8,%rsp; xor %eax,%eax; mov (%rbx),%rax; add $16,%rsp',True),
            ('partial-overlap','push $60; movb $0,1(%rsp); xor %eax,%eax; mov (%rsp),%rax',False),
            ('unknown-sp','push $60; mov %rsp,%rbx; mov %rbx,%rsp; xor %eax,%eax; mov (%rsp),%rax',False),
            ('indexed','push $60; xor %ecx,%ecx; xor %eax,%eax; mov (%rsp,%rcx),%rax',False),
            ('new-store','sub $8,%rsp; movq $60,(%rsp); xor %eax,%eax; mov (%rsp),%rax',False),
            ('overwritten','push $60; movq $60,(%rsp); xor %eax,%eax; mov (%rsp),%rax',False))
        with tempfile.TemporaryDirectory() as td:
            for name,body,positive in cases:
                with self.subTest(name=name):
                    src,obj,elf=(Path(td)/(name+suffix) for suffix in ('.S','.o','.elf'))
                    src.write_text(asm.replace('REPLACEME',body))
                    for cmd in (['as','--64','-o',obj,src],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
                        subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
                    img=load_supported_elf(elf)
                    with self.assertRaises(Unsupported):lift_image(img)
                    if not positive:
                        with self.assertRaises(Unsupported):lift_image(img,allow_linux_runtime=True)
                        continue  # Negative fixtures are admission-only.
                    p=lift_image(img,allow_linux_runtime=True)
                    self.assertTrue(any(type(e) is ir.Load for block in p.blocks for e in block.effects))
                    ref=ir_eval(p)
                    native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
                    self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
                    self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,b'',b'',None))

if __name__=='__main__':unittest.main()
