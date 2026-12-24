"""Owned static Linux x86-64 entry-profile fixture."""
import pathlib,platform,shutil,subprocess,tempfile,unittest
from chimera.elf import load_elf
from chimera.x86_lifter import lift_x86_image,Unsupported,LINUX_ENTRY_ZERO
from chimera.linux_guest_abi import lift_x86_process
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.dbt import execute as dbt_execute,backend_status

class LinuxEntryRegisters(unittest.TestCase):
    def test_kernel_entry_zeros_and_legacy_rejection(self):
        if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld','cc')):
            self.skipTest('requires Linux x86-64 toolchain')
        source=r"""
.text
.globl _start
_start:
    push %r15
    or %rax,%rdi
    pop %rax
    or %rax,%rdi
    or %r14,%rdi
    or %r13,%rdi
    or %r12,%rdi
    or %rbp,%rdi
    or %rbx,%rdi
    or %r11,%rdi
    or %r10,%rdi
    or %r9,%rdi
    or %r8,%rdi
    or %rsi,%rdi
    or %rdx,%rdi
    or %rcx,%rdi
    cmpq $0,%rdi
    jne fail
    mov $42,%edi
    mov $60,%eax
    syscall
fail:
    mov $99,%edi
    mov $60,%eax
    syscall
"""
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            def build(name,text):
                asm=p/(name+'.S');obj=p/(name+'.o');elf=p/name;asm.write_text(text)
                subprocess.run(['as','--64','-o',str(obj),str(asm)],check=True,timeout=30)
                subprocess.run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)],check=True,timeout=30)
                return elf
            elf=build('entry',source)
            native=subprocess.run([str(elf)],capture_output=True,timeout=30)
            self.assertEqual(native.returncode,42)
            image=load_elf(elf)
            with self.assertRaises(Unsupported):lift_x86_image(image)
            program=lift_x86_process(image,(b'owned',))
            regs={name:(value,known) for name,value,known in program.initial_regs}
            self.assertEqual(set(regs),set(LINUX_ENTRY_ZERO)|{'rsp'})
            for name in LINUX_ENTRY_ZERO:self.assertEqual(regs[name],(0,(1<<64)-1))
            self.assertTrue(all(v is None for _,v in program.initial_flags))
            ref=evaluate(program)
            self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,b'',b'',None))
            (p/'translated.c').write_text(emit_c(program))
            subprocess.run(['cc','-O2','-std=c11','-o',str(p/'translated'),str(p/'translated.c')],check=True,timeout=30)
            aot=subprocess.run([str(p/'translated')],capture_output=True,timeout=30)
            self.assertEqual((aot.returncode,aot.stdout,aot.stderr),(42,b'',b''))
            if backend_status()[0]:
                dbt=dbt_execute(program)
                self.assertEqual((dbt.status,dbt.stdout,dbt.stderr,dbt.fault),(42,b'',b'',None))
            rax=build('rax','.text\n.globl _start\n_start:\npush %rax\npop %rdi\nmov $60,%eax\nsyscall\n')
            with self.assertRaises(Unsupported):lift_x86_image(load_elf(rax))
            self.assertEqual(evaluate(lift_x86_image(load_elf(rax),linux_entry=True)).status,0)
            flags=build('flags','.text\n.globl _start\n_start:\nje done\ndone:\nmov $60,%eax\nxor %edi,%edi\nsyscall\n')
            with self.assertRaises(Unsupported):lift_x86_image(load_elf(flags),linux_entry=True)
