import pathlib,platform,shutil,struct,subprocess,tempfile,unittest
from chimera.elf import load_elf,load_supported_elf,inspect_static_elf,PT_LOAD,PT_TLS,PF_R,PF_X
from chimera.x86_lifter import lift_x86_image,lift_x86_dynamic,Unsupported
from chimera.linux_guest_abi import lift_x86_process
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.dbt import execute as dbt_execute,backend_status
from chimera.runner import make_plan

E=struct.Struct('<16sHHIQQQIHHHHHH')
P=struct.Struct('<IIQQQQQQ')

def synthetic(records):
    raw=bytearray(0x400)
    E.pack_into(raw,0,b'\x7fELF\x02\x01\x01'+bytes(9),2,62,1,0x400200,64,0,0,64,56,len(records),0,0,0)
    for n,r in enumerate(records):P.pack_into(raw,64+n*56,*r)
    raw[0x200]=0xc3;raw[0x280:0x282]=b'AB'
    return raw

class StaticTLSLoader(unittest.TestCase):
    def test_metadata_gate_and_program_headers(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'image'
            full=(PT_LOAD,PF_R|PF_X,0,0x400000,0,0x400,0x400,1)
            tls=(PT_TLS,PF_R,0x280,0x400280,0,2,16,16)
            p.write_bytes(synthetic([full,tls]))
            with self.assertRaises(ValueError):load_elf(p)
            image=load_supported_elf(p,allow_tls_metadata=True)
            self.assertEqual(image.tls,inspect_static_elf(p).tls)
            self.assertEqual((image.tls.image,image.tls.memsz,image.tls.align),(b'AB',16,16))
            self.assertEqual(len(image.segments),1)
            self.assertEqual(image.segments[0].data[0x280:0x282],b'AB')
            with self.assertRaises(Unsupported):lift_x86_image(image)
            with self.assertRaises(Unsupported):lift_x86_image(image,linux_entry=True)
            with self.assertRaises(Unsupported):lift_x86_image(image,allow_linux_runtime=True)
            with self.assertRaises(Unsupported):lift_x86_dynamic(image)
            missing=(PT_LOAD,PF_R|PF_X,0x200,0x400200,0,0x100,0x100,1)
            second=(PT_LOAD,PF_R,0,0x500000,0,0x400,0x400,1)
            for records in ([missing,tls],[full,second,tls]):
                p.write_bytes(synthetic(records))
                self.assertIsNone(inspect_static_elf(p).phdr)
                with self.assertRaisesRegex(ValueError,'PHDR'):load_elf(p,allow_tls_metadata=True)
            p.write_bytes(synthetic([full,tls,tls]))
            with self.assertRaises(ValueError):load_elf(p,allow_tls_metadata=True)

    def test_owned_static_tls_metadata_aux_parity(self):
        if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld','cc')):
            self.skipTest('requires Linux x86-64 toolchain')
        source=r"""
.section .tdata,"awT",@progbits
.balign 16
.byte 0x41,0x42
.section .tbss,"awT",@nobits
.balign 16
.zero 16
.text
.globl _start
_start:
    lea 32(%rsp),%rbx
    xor %r8d,%r8d
    xor %r9d,%r9d
scan:
    mov (%rbx),%rax
    test %rax,%rax
    je phdr
    cmp $3,%rax
    jne count
    mov 8(%rbx),%r9
count:
    cmp $5,%rax
    jne next
    mov 8(%rbx),%r8
next:
    add $16,%rbx
    jmp scan
phdr:
    test %r9,%r9
    je fail
again:
    test %r8,%r8
    je fail
    cmpl $7,(%r9)
    je found
    add $56,%r9
    sub $1,%r8
    jmp again
found:
    mov 16(%r9),%rsi
    mov 32(%r9),%rdx
    cmp $2,%rdx
    jne fail
    mov 40(%r9),%rax
    cmp $2,%rax
    jbe fail
    cmpb $0x41,(%rsi)
    jne fail
    cmpb $0x42,1(%rsi)
    jne fail
    mov $1,%eax
    mov $1,%edi
    syscall
    mov $42,%edi
    jmp quit
fail:
    mov $99,%edi
quit:
    mov $60,%eax
    syscall
"""
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);(p/'tls.S').write_text(source)
            subprocess.run(['as','--64','-o',str(p/'tls.o'),str(p/'tls.S')],check=True,timeout=30)
            subprocess.run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(p/'tls'),str(p/'tls.o')],check=True,timeout=30)
            native=subprocess.run([str(p/'tls')],env={},capture_output=True,timeout=30)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'AB',b''))
            with self.assertRaises(ValueError):load_elf(p/'tls')
            image=load_elf(p/'tls',allow_tls_metadata=True)
            self.assertIsNotNone(image.phdr)
            self.assertEqual((image.tls.image,image.tls.filesz),(b'AB',2))
            self.assertGreater(image.tls.memsz,image.tls.filesz)
            with self.assertRaises(Unsupported):lift_x86_process(image,(b'owned',))
            program=lift_x86_process(image,(b'owned',),allow_linux_runtime=True)
            self.assertEqual(program.segments,image.segments)
            ref=evaluate(program)
            self.assertEqual((ref.status,ref.stdout,ref.stderr,ref.fault),(42,b'AB',b'',None))
            (p/'translated.c').write_text(emit_c(program))
            subprocess.run(['cc','-std=c11','-O2','-o',str(p/'translated'),str(p/'translated.c')],check=True,timeout=30)
            aot=subprocess.run([str(p/'translated')],capture_output=True,timeout=30)
            self.assertEqual((aot.returncode,aot.stdout,aot.stderr),(42,b'AB',b''))
            if backend_status()[0]:
                dbt=dbt_execute(program,allow_linux_runtime=True)
                self.assertEqual((dbt.status,dbt.stdout,dbt.stderr,dbt.fault),(42,b'AB',b'',None))
                self.assertFalse(make_plan(p/'tls','dbt',allow_linux_runtime=True)['admitted'])
                self.assertFalse(make_plan(p/'tls','dbt',guest_entry=True)['admitted'])
                self.assertTrue(make_plan(p/'tls','dbt',guest_entry=True,allow_linux_runtime=True)['admitted'])
