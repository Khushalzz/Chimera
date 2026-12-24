"""Bounded virtual mmap return class: scalar exact-base stores only."""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Facts,Unsupported,mmap_store_disjoint
from chimera.ir.reference import ir_eval

class MmapDisjointTests(unittest.TestCase):
    def test_return_class_lifecycle(self):
        f=Facts(track_constants=True).put('rax',mmap_result=True)
        self.assertTrue(f.mmap_result('rax'))
        self.assertIsNone(f.value('rax'))
        self.assertTrue(f.join(f).mmap_result('rax'))
        self.assertFalse(f.join(f.put('rax')).mmap_result('rax'))
        self.assertFalse(f.put('rax',w=32,mmap_result=True).mmap_result('rax'))
        self.assertFalse(f.put('rax',w=8).mmap_result('rax'))
        self.assertFalse(f.forget('rax').mmap_result('rax'))
        self.assertTrue(f.with_flags(()).mmap_result('rax'))
        self.assertTrue(all(mmap_store_disjoint(w) for w in (1,2,4,8)))
        self.assertFalse(mmap_store_disjoint(16))

    def test_owned_scalar_stores(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        asm="""\
.global _start
.text
_start:
    mov $60,%eax
    push %rax
    mov $9,%eax
    xor %edi,%edi
    mov $LENGTH,%esi
    mov $3,%edx
    mov $0x22,%r10d
    mov $-1,%r8
    xor %r9d,%r9d
    syscall
    mov %rax,%rbx
    REPLACEME
    pop %rax
    mov $42,%edi
    syscall
.section .note.GNU-stack,"",@progbits
"""
        cases=(
            ('direct','movq $17,(%rax)',4096,True,True),
            ('copy','movq $17,(%rbx)',4096,True,True),
            ('errno','movq $17,(%rbx)',0,True,False),
            ('offset','movq $17,8(%rbx)',4096,False,False),
            ('indexed','movq $17,(%rbx,%rdx)',4096,False,False),
            ('partial','mov $0,%bl; movq $17,(%rbx)',4096,False,False),
            ('truncate','mov %ebx,%ebx; movq $17,(%rbx)',4096,False,False),
            ('arith','add $0,%rbx; movq $17,(%rbx)',4096,False,False),
        )
        with tempfile.TemporaryDirectory() as td:
            for name,body,length,admit,positive in cases:
                with self.subTest(name=name):
                    src,obj,elf=(Path(td)/(name+s) for s in ('.S','.o','.elf'))
                    src.write_text(asm.replace('REPLACEME',body).replace('LENGTH',str(length)))
                    for cmd in (['as','--64','-o',obj,src],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
                        subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
                    img=load_supported_elf(elf)
                    with self.assertRaises(Unsupported):lift_image(img)
                    if not admit:
                        with self.assertRaises(Unsupported):lift_image(img,allow_linux_runtime=True)
                        continue
                    p=lift_image(img,allow_linux_runtime=True)
                    ref=ir_eval(p)
                    if positive:
                        native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
                        self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
                        self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,b'',b'',None))
                    else:
                        self.assertEqual(ref.status,125)
                        self.assertIsNotNone(ref.fault)
if __name__=='__main__':unittest.main()
