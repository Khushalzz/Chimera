"""Bounded relative-stack facts on self-authored static call fixtures."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Facts,Unsupported,MAX_STACK_FACTS
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

class StackFactTests(unittest.TestCase):
    def test_relative_slots_and_equal_join(self):
        f=Facts(track_constants=True).push_value(42).push_value(None)
        self.assertEqual(f.stack_values,((8,42),))
        self.assertEqual(f.pop_value()[0],None)
        restored=f.pop_value()[1]
        self.assertEqual(restored.pop_value()[0],42)
        self.assertEqual(f.store_relative(0,8).stack_values,((8,42),))
        self.assertEqual(f.store_relative(7,2).stack_values,())
        self.assertEqual(f.store_relative(None,8).stack_values,())
        self.assertEqual(f.put('rsp',stack_delta=-16).stack_values,((24,42),))
        self.assertEqual(f.put('rsp').stack_values,())
        self.assertEqual(f.join(f).stack_values,f.stack_values)
        self.assertEqual(f.join(f.clear_stack()).stack_values,())
        self.assertEqual(f.join(Facts(track_constants=True).push_value(43).push_value(None)).stack_values,())
        g=Facts(track_constants=True)
        for i in range(MAX_STACK_FACTS+4):g=g.push_value(i)
        self.assertEqual(len(g.stack_values),MAX_STACK_FACTS)
    def test_owned_saved_and_clobbered_pointer(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        asm="""\
.global _start
.text
_start:
    lea leaf(%rip),%r14
    push %r14
    call clobber
    pop %r14
    mov $40,%edi
    call *%r14
    mov $60,%eax
    syscall
clobber:
    sub $16,%rsp
    REPLACEME
    xor %r14d,%r14d
    lea 16(%rsp),%rsp
    ret
leaf:
    add $2,%edi
    ret
.section .note.GNU-stack,"",@progbits
"""
        cases=(('positive','movq $7,(%rsp)',True),
               ('overlap','movb $0,25(%rsp)',False),
               ('alias','lea 24(%rsp),%rbx; movq $0,(%rbx)',False),
               ('unknown-sp','mov %rsp,%rbx; mov %rbx,%rsp',False))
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
                        with self.assertRaisesRegex(Unsupported,'not statically singleton'):
                            lift_image(img,allow_linux_runtime=True)
                        continue  # Never execute negative target fixtures.
                    p=lift_image(img,allow_linux_runtime=True)
                    calls=[b for b in p.blocks if type(b.terminator) is ir.Call and b.effects and type(b.effects[-1]) is ir.CheckTarget]
                    self.assertEqual(len(calls),1)
                    r=ir_eval(p)
                    native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
                    self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
                    self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(42,b'',b'',None))
if __name__=='__main__':unittest.main()
