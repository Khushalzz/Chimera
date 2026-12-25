import struct
import unittest
from chimera.elf import Segment, PF_R, PF_W
from chimera.memory import MemoryFault
from chimera.linux_guest_abi import *

class LinuxGuestABI(unittest.TestCase):
    def test_stack_vectors(self):
        s=build_entry_stack((b'owned',b'a'),(b'LANG=C',),entry=0x401000,
                            phdr=(0x400040,56,3))
        self.assertEqual(s.sp%16,0)
        self.assertEqual(s.top-s.sp,len(s.initialized))
        words=struct.unpack_from('<8Q',s.initialized)
        self.assertEqual(words[0],2)
        self.assertEqual(words[3],0)
        self.assertEqual(words[5],0)
        def at(ptr):
            return s.initialized[ptr-s.sp:].split(b'\0',1)[0]
        self.assertEqual([at(words[1]),at(words[2]),at(words[4])],
                         [b'owned',b'a',b'LANG=C'])
        i=6*8; aux={}
        while True:
            tag,val=struct.unpack_from('<QQ',s.initialized,i); i+=16
            if tag==AT_NULL:
                self.assertEqual(val,0)
                break
            aux[tag]=val
        self.assertEqual(aux[AT_ENTRY],0x401000)
        self.assertEqual(aux[AT_PAGESZ],4096)
        self.assertEqual(aux[AT_EXECFN],words[1])
        self.assertEqual((aux[AT_PHDR],aux[AT_PHENT],aux[AT_PHNUM]),(0x400040,56,3))
        rnd=aux[AT_RANDOM]-s.sp
        self.assertEqual(s.initialized[rnd:rnd+16],bytes(range(16)))

    def test_stack_limits(self):
        for args in ((b'a\0b',),(),(b'x'*17000,),(b'x',)*129):
            with self.assertRaises(ValueError): build_entry_stack(args,(),entry=0x1000)
        with self.assertRaises(ValueError):
            build_entry_stack((b'a'*4000,),(),entry=0x1000,size=4096)
        with self.assertRaises(ValueError):
            build_entry_stack((b'x',),(),entry=0x1000,phdr=((1<<64)-1,56,1))

    def test_virtual_io(self):
        m=VirtualServices((Segment(0x1000,b'',16,PF_R|PF_W),),stdin=b'hello')
        self.assertEqual(m.read_input(7,0x1000,5),EBADF)
        self.assertEqual(m.read_input(0,0x2000,5),EFAULT)
        self.assertEqual(m.read_input(0,0x1000,3),3)
        self.assertEqual(m.write_output(1,0x1000,3),3)
        self.assertEqual(m.read_input(0,0x1000,3),2)
        self.assertEqual(m.write_output(2,0x1000,2),2)
        self.assertEqual(m.read_input(0,0x1000,3),0)
        self.assertEqual(m.stdout,b'hel')
        self.assertEqual(m.stderr,b'lo')

    def test_virtual_memory(self):
        m=VirtualServices(())
        a=m.map_anonymous(3); b=m.map_anonymous(PAGE)
        self.assertEqual((a,b),(ARENA_LO,ARENA_LO+PAGE))
        self.assertEqual(m.read(a,3),b'\0'*3)
        m.write(a,b'abc')
        self.assertEqual(m.read(a,3),b'abc')
        with self.assertRaises(MemoryFault): m.read(a+PAGE-1,2)
        self.assertEqual(m.unmap_anonymous(a+1,3),EINVAL)
        self.assertEqual(m.unmap_anonymous(a,3),0)
        with self.assertRaises(MemoryFault): m.read(a,1)
        self.assertEqual(m.map_anonymous(ARENA_SIZE),ENOMEM)

class EntryIntegration(unittest.TestCase):
    def test_owned_start_native_parity(self):
        import pathlib, platform, shutil, subprocess, tempfile
        from dataclasses import replace
        from chimera.elf import load_elf
        from chimera.ir import schema as ir
        from chimera.ir.reference import evaluate
        from chimera.c_lowerer import emit_c
        if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld','cc')):
            self.skipTest('requires native Linux x86-64 assembler, linker and compiler')
        source = r"""
.text
.globl _start
_start:
    cmpq $2,(%rsp)
    jne fail
    mov 16(%rsp),%rsi
    mov $1,%eax
    mov $1,%edi
    mov $5,%edx
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
fail:
    mov $99,%edi
    mov $60,%eax
    syscall
"""
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            (p/'entry.S').write_text(source)
            def run(cmd):
                return subprocess.run(cmd,check=True,capture_output=True,timeout=30)
            run(['as','--64','-o',str(p/'entry.o'),str(p/'entry.S')])
            run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(p/'entry'),str(p/'entry.o')])
            native=run([str(p/'entry'),'hello'])
            program=lift_x86_process(load_elf(p/'entry'),(b'owned',b'hello'))
            result=evaluate(program)
            self.assertIsNone(result.fault)
            self.assertEqual((result.status,result.stdout,result.stderr),(0,b'hello',b''))
            from chimera.dbt import execute as execute_dbt
            jit=execute_dbt(program)
            self.assertEqual((jit.status,jit.stdout,jit.stderr,jit.fault),(0,b'hello',b'',None))
            (p/'entry.c').write_text(emit_c(program))
            run(['cc','-std=c11','-O2','-o',str(p/'translated'),str(p/'entry.c')])
            translated=run([str(p/'translated')])
            self.assertEqual((native.returncode,native.stdout,native.stderr),
                             (translated.returncode,translated.stdout,translated.stderr))
            empty=replace(program,stack=replace(program.stack,initial=b''))
            self.assertIn('undefined synthetic stack',evaluate(empty).fault)
            self.assertIn('undefined synthetic stack',execute_dbt(empty).fault)
            oversized=replace(program,stack=replace(program.stack,initial=b'x'*(program.stack.size+1)))
            with self.assertRaises(ir.InvalidIR):ir.validate(oversized)
            with self.assertRaises(ir.InvalidIR):emit_c(program,freestanding=True)
            import sys,json
            hostcli=[sys.executable,'-m','chimera']
            for backend in ('aot','dbt'):
                for argument in ('hello','world'):
                    cmd=hostcli+['run',str(p/'entry'),'--backend',backend,'--trust-input','--guest-entry','--',argument]
                    actual=run(cmd); expected=run([str(p/'entry'),argument])
                    self.assertEqual((actual.returncode,actual.stdout,actual.stderr),(expected.returncode,expected.stdout,expected.stderr))
                plan=run(hostcli+['plan',str(p/'entry'),'--backend',backend,'--guest-entry','--','hello'])
                self.assertTrue(json.loads(plan.stdout)['guest_entry'])
                reject=subprocess.run(hostcli+['plan',str(p/'entry'),'--backend',backend,'--','hello'],capture_output=True,timeout=30)
                self.assertEqual(reject.returncode,1);self.assertIn('does not implement guest argv',json.loads(reject.stdout)['reason'])
                no_trust=subprocess.run(hostcli+['run',str(p/'entry'),'--backend',backend,'--guest-entry','--','hello'],capture_output=True,timeout=30)
                self.assertEqual(no_trust.returncode,1)
            reject=subprocess.run(hostcli+['plan',str(p/'entry'),'--backend','native','--guest-entry'],capture_output=True,timeout=30)
            self.assertEqual(reject.returncode,1)

if __name__=='__main__':
    unittest.main()
