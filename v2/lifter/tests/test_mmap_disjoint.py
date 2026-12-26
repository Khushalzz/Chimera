"""Bounded virtual mmap return class: scalar exact-base stores only."""
from pathlib import Path
import os,platform,shutil,subprocess,tempfile,unittest
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Facts,Unsupported,mmap_store_disjoint
from chimera.ir.reference import ir_eval
from chimera.dbt import execute,backend_status
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for,verify_target

ASM="""\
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
                    src.write_text(ASM.replace('REPLACEME',body).replace('LENGTH',str(length)))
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

    def positive_program(self,td,name,body):
        # Only compile and execute the two self-authored, positive cases.
        src,obj,elf=(Path(td)/(name+s) for s in ('.S','.o','.elf'))
        # Read the stored value back for the exit status, retaining the saved
        # syscall selector across the exact-base store.
        asm=ASM.replace('mov $42,%edi','mov (%rbx),%rdi')
        src.write_text(asm.replace('REPLACEME',body).replace('LENGTH','4096'))
        for cmd in (['as','--64','-o',obj,src],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
            subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
        p=lift_image(load_supported_elf(elf),allow_linux_runtime=True)
        ref=ir_eval(p)
        native=subprocess.run([str(elf)],capture_output=True,timeout=10)
        self.assertEqual((native.returncode,native.stdout,native.stderr),(17,b'',b''))
        self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(17,b'',b'',None))
        return p,ref

    def require_positive_tools(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')

    def test_owned_positive_dbt(self):
        self.require_positive_tools()
        if not backend_status()[0]:self.skipTest('optional LLVM DBT unavailable')
        with tempfile.TemporaryDirectory() as td:
            for name,body in (('direct','movq $17,(%rax)'),('copy','movq $17,(%rbx)')):
                p,ref=self.positive_program(td,name,body)
                for shared in (False,True):
                    with self.subTest(name=name,shared=shared):
                        got=execute(p,allow_linux_runtime=True,shared_engine=shared)
                        self.assertEqual((got.status,got.stdout,got.stderr,got.fault,got.steps),
                            (ref.status,ref.stdout,ref.stderr,ref.fault,ref.steps))

    def check_positive_aot(self,arch):
        self.require_positive_tools()
        emu=None if arch=='x86_64' else (shutil.which('qemu-'+arch) or shutil.which('qemu-'+arch+'-static'))
        if arch!='x86_64' and not emu:self.skipTest('QEMU target unavailable')
        try:cc=compiler_for(arch)
        except RuntimeError as e:self.skipTest(str(e))
        with tempfile.TemporaryDirectory() as td:
            for name,body in (('direct','movq $17,(%rax)'),('copy','movq $17,(%rbx)')):
                with self.subTest(name=name,arch=arch):
                    p,ref=self.positive_program(td,name,body)
                    c=Path(td)/(name+'.c');exe=Path(td)/(name+'.translated')
                    c.write_text(emit_c(p))
                    env=os.environ.copy()
                    env.setdefault('ZIG_LOCAL_CACHE_DIR',str(Path(td)/'zl'))
                    env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(Path(td)/'zg'))
                    proc=subprocess.run([*cc,'-std=c11','-O2','-static',str(c),'-o',str(exe)],
                        capture_output=True,env=env,timeout=180)
                    self.assertEqual(proc.returncode,0,proc.stderr.decode(errors='replace'))
                    verify_target(exe,arch)
                    got=subprocess.run(([emu] if emu else [])+[str(exe)],capture_output=True,timeout=20)
                    self.assertEqual((got.returncode,got.stdout,got.stderr),(ref.status,ref.stdout,ref.stderr))

    def test_owned_positive_x86_aot(self):self.check_positive_aot('x86_64')
    def test_owned_positive_arm_aot(self):self.check_positive_aot('aarch64')

if __name__=='__main__':unittest.main()
