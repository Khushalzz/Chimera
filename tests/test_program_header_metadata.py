import pathlib,platform,shutil,struct,subprocess,tempfile,unittest
from chimera.elf import load_elf,inspect_static_elf,PF_R,PF_X,PT_LOAD,PT_PHDR,PT_TLS
from chimera.linux_guest_abi import lift_x86_process
from chimera.ir.reference import evaluate

E=struct.Struct('<16sHHIQQQIHHHHHH')
P=struct.Struct('<IIQQQQQQ')

def synthetic(records, *, size=0x400):
    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
    raw=bytearray(size)
    E.pack_into(raw,0,ident,2,62,1,0x400200,64,0,0,64,56,len(records),0,0,0)
    for n,r in enumerate(records):P.pack_into(raw,64+n*56,*r)
    raw[0x200:0x201]=b'\xc3'
    raw[0x280:0x282]=b'AB'
    return raw

class ProgramHeaderMetadata(unittest.TestCase):
    def test_mapping_cases(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'guest'
            def image(records):
                p.write_bytes(synthetic(records));return load_elf(p)
            full=(PT_LOAD,PF_R|PF_X,0,0x400000,0,0x400,0x400,1)
            x=image([full])
            self.assertEqual(x.phdr,(0x400040,56,1))
            self.assertIsNone(x.phdr_issue)
            # Header is in the input file but not in modeled guest memory.
            missing=(PT_LOAD,PF_R|PF_X,0x200,0x400200,0,0x100,0x100,1)
            x=image([missing]);self.assertIsNone(x.phdr);self.assertIn('missing',x.phdr_issue)
            # Readable segment starts at table but ends before table is complete.
            short=(PT_LOAD,PF_R,64,0x500040,0,8,8,1)
            x=image([missing,short]);self.assertIsNone(x.phdr);self.assertIn('missing',x.phdr_issue)
            other=(PT_LOAD,PF_R,0,0x500000,0,0x400,0x400,1)
            x=image([full,other]);self.assertIsNone(x.phdr);self.assertIn('ambiguous',x.phdr_issue)
            valid=(PT_PHDR,PF_R,64,0x400040,0,112,112,8)
            self.assertEqual(image([full,valid]).phdr,(0x400040,56,2))
            bad=(PT_PHDR,PF_R,64,0x400048,0,112,112,8)
            self.assertIn('inconsistent',image([full,bad]).phdr_issue)
            raw=synthetic([full]);p.write_bytes(raw[:100])
            with self.assertRaises(ValueError):load_elf(p)

    def test_tls_is_metadata_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'guest'
            full=(PT_LOAD,PF_R|PF_X,0,0x400000,0,0x400,0x400,1)
            tls=(PT_TLS,PF_R,0x280,0x400280,0,2,8,8)
            p.write_bytes(synthetic([full,tls]))
            with self.assertRaises(ValueError):load_elf(p)
            info=inspect_static_elf(p)
            self.assertEqual((info.tls.image,info.tls.filesz,info.tls.memsz,info.tls.align),(b'AB',2,8,8))
            self.assertFalse(hasattr(info,'segments'))
            p.write_bytes(synthetic([full,tls,tls]))
            with self.assertRaises(ValueError):inspect_static_elf(p)
            bad=(PT_TLS,PF_R,0x280,0x500280,0,2,8,8)
            p.write_bytes(synthetic([full,bad]))
            with self.assertRaises(ValueError):inspect_static_elf(p)

    def test_native_auxv(self):
        if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('requires Linux x86-64 assembler/linker')
        source=r"""
.text
.globl _start
_start:
    lea 32(%rsp),%rbx
    xor %r8d,%r8d
    xor %r9d,%r9d
    xor %r10d,%r10d
scan:
    mov (%rbx),%rax
    test %rax,%rax
    je done
    cmp $3,%rax
    jne ent
    mov 8(%rbx),%r8
ent:
    cmp $4,%rax
    jne num
    mov 8(%rbx),%r9
num:
    cmp $5,%rax
    jne next
    mov 8(%rbx),%r10
next:
    add $16,%rbx
    jmp scan
done:
    sub $24,%rsp
    mov %r8,(%rsp)
    mov %r9,8(%rsp)
    mov %r10,16(%rsp)
    mov %rsp,%rsi
    mov $24,%edx
    mov $1,%eax
    mov $1,%edi
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
"""
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            (p/'aux.S').write_text(source)
            subprocess.run(['as','--64','-o',str(p/'aux.o'),str(p/'aux.S')],check=True,timeout=30)
            subprocess.run(['ld','-m','elf_x86_64','-static','-s','--build-id=none','-o',str(p/'aux'),str(p/'aux.o')],check=True,timeout=30)
            native=subprocess.run([str(p/'aux')],env={},capture_output=True,timeout=30)
            self.assertEqual(native.returncode,0)
            image=load_elf(p/'aux')
            self.assertIsNotNone(image.phdr)
            self.assertEqual(native.stdout,struct.pack('<QQQ',*image.phdr))
            result=evaluate(lift_x86_process(image,(b'owned',)))
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(0,native.stdout,b'',None))
