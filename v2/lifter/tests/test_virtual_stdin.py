"""Only original owned freestanding fixtures, no external guest binaries."""
import pathlib, platform, shutil, subprocess, tempfile, unittest
from chimera.elf import Segment,PF_R,PF_W,load_elf
from chimera.memory import GuestMemory
from chimera.virtual_stdin import VirtualInput,MAX_INPUT,EBADF,EFAULT,EINVAL
from chimera.x86_lifter import lift_x86_image
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.dbt import execute as dbt_execute,backend_status

class VirtualInputTests(unittest.TestCase):
    def test_transaction_and_cursor(self):
        mem=GuestMemory([Segment(0x1000,b'----',4,PF_R|PF_W),Segment(0x2000,b'xx',2,PF_R)])
        inp=VirtualInput(b'HELLO')
        self.assertEqual(inp.read_into(1,0x1000,2,mem.write),EBADF)
        self.assertEqual(inp.read_into(0,0x1000,MAX_INPUT+1,mem.write),EINVAL)
        self.assertEqual(inp.read_into(0,0x1000,5,mem.write),EFAULT)
        self.assertEqual(inp.read_into(0,0x2000,1,mem.write),EFAULT)
        self.assertEqual(inp.read_into(0,(1<<64)-1,2,mem.write),EFAULT)
        self.assertEqual(mem.read(0x1000,4),b'----')
        self.assertEqual(inp.read_into(0,0,0,mem.write),0)
        self.assertEqual(inp.read_into(0,0x1000,2,mem.write),2)
        self.assertEqual(mem.read(0x1000,4),b'HE--')
        self.assertEqual(inp.read_into(0,0x1001,10,mem.write),3)
        self.assertEqual(mem.read(0x1000,4),b'HLLO')
        self.assertEqual(inp.read_into(0,0,1,mem.write),0)
        self.assertEqual(mem.read(0x1000,4),b'HLLO')

    def test_read_error_is_negative_guest_result_without_diagnostic(self):
        from chimera.ir import schema as ir
        entry,end=ir.Key(0x1000),ir.Key(0x1004)
        result=ir.Value(0,64)
        program=ir.Program((ir.RegDecl('rax'),),(),(),(),None,entry,(
            ir.Block(entry,(),ir.Syscall('read',(ir.Const(0,64),ir.Const((1<<64)-1,64),ir.Const(2,64)),'rax',end)),
            ir.Block(end,(ir.ReadReg(result,'rax'),),ir.Exit(result))))
        actual=evaluate(program,stdin=b'xy')
        self.assertEqual((actual.status,actual.stdout,actual.stderr,actual.fault),(242,b'',b'',None))
        if backend_status()[0]:
            actual=dbt_execute(program,stdin=b'xy')
            self.assertEqual((actual.status,actual.stdout,actual.stderr,actual.fault),(242,b'',b'',None))

    def test_owned_read_echo(self):
        if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('requires native Linux x86-64 assembler and linker')
        source=r"""
.text
.globl _start
_start:
    sub $16,%rsp
    xor %eax,%eax
    xor %edi,%edi
    mov %rsp,%rsi
    mov $2,%edx
    syscall
    test %rax,%rax
    je done
    cmp $2,%rax
    jne fail
    mov %eax,%edx
    mov $1,%eax
    mov $1,%edi
    syscall
    xor %eax,%eax
    xor %edi,%edi
    mov %rsp,%rsi
    mov $10,%edx
    syscall
    cmp $3,%rax
    jne fail
    mov %eax,%edx
    mov $1,%eax
    mov $1,%edi
    syscall
    xor %eax,%eax
    xor %edi,%edi
    mov $10,%edx
    syscall
    test %rax,%rax
    jne fail
done:
    xor %edi,%edi
    mov $60,%eax
    syscall
fail:
    mov $99,%edi
    mov $60,%eax
    syscall
"""
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);(p/'echo.S').write_text(source)
            subprocess.run(['as','--64','-o',str(p/'echo.o'),str(p/'echo.S')],check=True,timeout=30)
            subprocess.run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(p/'echo'),str(p/'echo.o')],check=True,timeout=30)
            native=subprocess.run([str(p/'echo')],input=b'HELLO',capture_output=True,timeout=30)
            image=load_elf(p/'echo')
            with self.assertRaises(ValueError):lift_x86_image(image)
            program=lift_x86_image(image,allow_read=True)
            with self.assertRaises(ValueError):emit_c(program)
            with self.assertRaises(ValueError):evaluate(program)
            result=evaluate(program,stdin=b'HELLO')
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(native.returncode,native.stdout,native.stderr,None))
            self.assertEqual(result.stdout,b'HELLO')
            self.assertEqual(result,evaluate(program,stdin=b'HELLO'))
            if backend_status()[0]:
                with self.assertRaises(ValueError):dbt_execute(program)
                dbt=dbt_execute(program,stdin=b'HELLO')
                self.assertEqual((dbt.status,dbt.stdout,dbt.stderr,dbt.fault),(0,b'HELLO',b'',None))
                import sys,json
                cli=[sys.executable,'-m','chimera'];base=[str(p/'echo'),'--backend','dbt']
                run=lambda args:subprocess.run(cli+args,capture_output=True,timeout=60)
                for value in ('HELLO',''):
                    a=run(['run',*base,'--trust-input','--stdin-text',value]);self.assertEqual((a.returncode,a.stdout,a.stderr),(0,value.encode(),b''))
                plan=run(['plan',*base,'--stdin-text','HELLO']);self.assertEqual(plan.returncode,0);self.assertTrue(json.loads(plan.stdout)['virtual_stdin']);self.assertNotIn(b'HELLO',plan.stdout)
                self.assertEqual(run(['plan',*base]).returncode,1)
                self.assertEqual(run(['run',*base,'--stdin-text','HELLO']).returncode,1)
                self.assertEqual(run(['plan',*base,'--guest-entry','--stdin-text','HELLO']).returncode,1)
                for backend in ('aot','native','qemu'):
                    self.assertEqual(run(['plan',str(p/'echo'),'--backend',backend,'--stdin-text','HELLO']).returncode,1)
