"""Owned explicit process-entry stack alignment / exact aliases."""
from pathlib import Path
import platform, shutil, subprocess, tempfile, unittest
from chimera.elf import load_supported_elf
from chimera.x86_lifter import Facts, Unsupported, lift_x86_image
from chimera.ir.reference import ir_eval

class AlignedStackAliasTests(unittest.TestCase):
    def test_residue_lifecycle(self):
        f=Facts(frozenset({'rsp'}),track_constants=True,rsp_mod16=0)
        a=f.push_value(60)
        self.assertEqual(a.rsp_mod16,8)
        self.assertEqual(a.pop_value()[1].rsp_mod16,0)
        self.assertIsNone(a.join(f).rsp_mod16)
        self.assertIsNone(a.put('rsp').rsp_mod16)
        self.assertIsNone(a.forget('rsp').rsp_mod16)
        self.assertEqual(a.with_vector('xmm0').with_flags(()).rsp_mod16,8)

    def test_owned_align_index_difference_and_store(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        asm=""".global _start
.text
_start:
    push $60
    sub $16,%rsp
    lea 1(%rsp),%rax
    mov %rax,%rcx
    and $-16,%rcx
    mov $8,%edx
    lea (%rax,%rdx),%rdi
    sub %rcx,%rdi
    cmp $17,%rdi
    jne bad
    mov $8,%edx
    REPLACE
    add $16,%rsp
    pop %rax
    mov $42,%edi
    syscall
bad:
    mov $99,%edi
    mov $60,%eax
    syscall
.section .note.GNU-stack,"",@progbits
"""
        # RSP is now 8 mod 16, so RCX = RSP-8. The disjoint write at
        # [RCX+8] starts at RSP, whereas [RCX+24] hits the saved qword.
        for name,body,admit in (
            ('disjoint','movb $17,(%rcx,%rdx)',True),
            ('overlap','movb $0,16(%rcx,%rdx)',False),
            ('exact_alias_arithmetic','add $8,%rcx; movb $17,(%rcx)',True),
            ('clobber','mov $0,%cl; movb $17,(%rcx)',False),
            ('unknown_index','mov %rsp,%rdx; movb $17,(%rcx,%rdx)',False)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                source,obj,elf=(Path(td)/(name+x) for x in ('.S','.o','.elf'))
                source.write_text(asm.replace('REPLACE',body))
                for cmd in (['as','--64','-o',obj,source],['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,obj]):
                    subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
                image=load_supported_elf(elf)
                # Legacy runtime profile deliberately does not obtain the
                # new residue or derived-index/arithmetic facts.
                with self.assertRaises(Unsupported):
                    lift_x86_image(image,allow_linux_runtime=True)
                if not admit:
                    with self.assertRaises(Unsupported):
                        lift_x86_image(image,linux_entry=True,allow_linux_runtime=True)
                    continue
                p=lift_x86_image(image,linux_entry=True,allow_linux_runtime=True)
                ref=ir_eval(p)
                native=subprocess.run([str(elf)],capture_output=True,timeout=5)
                self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
                self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,b'',b'',None))

if __name__=='__main__':unittest.main()
