"""Owned register NOT/NEG, including legacy high-byte partial writes.

Compare independent value/flag oracle with the original native executable,
reference evaluator, both DBT modes, and emitted native C.
"""
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera import dbt
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.ir.reference import ir_eval

MASK=(1<<64)-1
FORMS=(('al',8,0),('ah',8,8),('ax',16,0),('eax',32,0),('rax',64,0))
SUFFIX=('c','o','s','z','p')

def fixture():
    lines=['.global _start','.text','_start:','lea buffer(%rip), %rsi']
    expected=bytearray()
    for op in ('not','neg'):
        for reg,w,lsb in FORMS:
            mask=(1<<w)-1;sign=1<<(w-1);field=mask<<lsb
            for a in (0,1,sign-1,sign,mask):
                for borrow in (bool(a&1),):
                    n=len(expected)
                    initial=(0xdeadbeef12345678&~field)|(a<<lsb)
                    v=(~a if op=='not' else -a)&mask
                    final=v if w==32 else ((initial&~field)|(v<<lsb))&MASK
                    # cmp $0,%ecx after ECX=0 yields ZF/PF; cmp $1,%ecx
                    # yields CF/SF/PF, with OF clear in both.
                    flags=(borrow,False,borrow,not borrow,True) if op=='not' else (
                        a!=0,a==sign,bool(v&sign),v==0,(v&255).bit_count()%2==0)
                    lines.extend(('mov $0, %ecx',f'cmp ${int(borrow)}, %ecx',
                        f'movabs ${initial:#x}, %rax',f'{op} %{reg}',f'mov %rax, {n}(%rsi)'))
                    expected.extend(final.to_bytes(8,'little'))
                    for i,(suffix,value) in enumerate(zip(SUFFIX,flags)):
                        lines.append(f'set{suffix} {n+8+i}(%rsi)');expected.append(int(value))
    lines.extend(('mov $1, %eax','mov $1, %edi',f'mov ${len(expected)}, %edx','syscall',
        'xor %edi,%edi','mov $60,%eax','syscall','.bss','buffer:',f'.zero {len(expected)}',
        '.section .note.GNU-stack,"",@progbits'))
    return '\n'.join(lines)+'\n',bytes(expected)

class UnaryFlagsTests(unittest.TestCase):
    def test_owned_partial_register_and_flags_all_backends(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native x86-64 Linux binutils required')
        available,reason=dbt.backend_status()
        if not available:self.skipTest(reason)
        asm,want=fixture()
        with tempfile.TemporaryDirectory() as td:
            src,obj,elf=(Path(td)/n for n in ('fixture.S','fixture.o','owned-unary'))
            src.write_text(asm)
            for cmd in (['as','--64','-o',str(obj),str(src)],
                        ['ld','-m','elf_x86_64','-static','-s','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(cmd,capture_output=True,check=True,timeout=30)
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(0,want,b''))
            p=lift_image(load_supported_elf(elf))
            for mode in ('reference','dbt','shared'):
                with self.subTest(mode=mode):
                    r=ir_eval(p) if mode=='reference' else dbt.execute(p,shared_engine=mode=='shared')
                    self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(0,want,b'',None))
            from test_whole_ir_vector_aot import TestVectorCExecution,HOST
            harness=TestVectorCExecution('test_x86_positive')
            harness.setUp()
            try:
                cc,emu=harness.setup_target(HOST)
                r=harness.check_program(HOST,cc,emu,'owned-unary-flags',p)
                self.assertEqual((r.status,r.stdout,r.stderr),(0,want,b''))
            finally:
                harness.doCleanups()

if __name__=='__main__':unittest.main()
