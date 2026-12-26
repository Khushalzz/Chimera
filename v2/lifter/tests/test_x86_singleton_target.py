"""Owned singleton indirect register transfer; never unrestricted dispatch."""
from dataclasses import replace
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import Facts,Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

def image(code):
    payload=bytes.fromhex(code)
    return ElfImage(0x1000,(Segment(0x1000,payload,len(payload),PF_R|PF_X),))
EXIT42='bf2a000000 b83c000000 0f05'
class SingletonTargetTests(unittest.TestCase):
    def test_known_jump_and_mismatch_fail_closed(self):
        img=image('b807100000 ffe0 '+EXIT42)
        with self.assertRaises(Unsupported):lift_image(img)
        p=lift_image(img,allow_linux_runtime=True)
        b=next(b for b in p.blocks if isinstance(b.effects[-1] if b.effects else None,ir.CheckTarget))
        self.assertEqual(b.effects[-1].expected,0x1007)
        self.assertEqual(b.terminator,ir.Goto(ir.Key(0x1007)))
        self.assertEqual(ir_eval(p).status,42)
        first=next(b for b in p.blocks if b.key==p.entry)
        changed=replace(first,effects=(replace(first.effects[0],src=ir.Const(0x2000,32)),))
        mismatched=replace(p,blocks=tuple(changed if x.key==first.key else x for x in p.blocks))
        r=ir_eval(mismatched)
        self.assertEqual((r.status,r.fault,r.stdout),(125,'guest indirect target mismatch',b''))
        from chimera.dbt import execute
        for shared in (False,True):
            j=execute(mismatched,allow_linux_runtime=True,shared_engine=shared)
            self.assertEqual((j.status,j.fault,j.stdout,j.stderr),(r.status,r.fault,r.stdout,r.stderr))
        from chimera.c_lowerer import emit_c
        from chimera.__main__ import compiler_for
        with tempfile.TemporaryDirectory() as td:
            c=Path(td)/'guard.c';exe=Path(td)/'guard';c.write_text(emit_c(mismatched))
            subprocess.run([*compiler_for('x86_64'),'-O2','-static',str(c),'-o',str(exe)],check=True,capture_output=True,timeout=60)
            fault=subprocess.run([str(exe)],capture_output=True,timeout=10)
            self.assertEqual((fault.returncode,fault.stdout,fault.stderr),(r.status,r.stdout,r.stderr))
        for bad in (replace(p,linux_runtime=False),
                    replace(p,blocks=tuple(replace(x,effects=x.effects+(ir.WriteReg('rax',ir.Const(0,64)),)) if x.key==b.key else x for x in p.blocks)),
                    replace(p,blocks=tuple(replace(x,effects=x.effects[:-1]+(replace(x.effects[-1],expected=0x1008),)) if x.key==b.key else x for x in p.blocks))):
            with self.assertRaises(ir.InvalidIR):ir.validate(bad)
    def test_unknown_memory_and_nonexecutable_targets_reject(self):
        for code in ('4889e0 ffe0','b807100000 ff20','b800300000 ffe0','b801100000 ffe0',
                     '4889e0 ffd0','b809100000 66ffe0'):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image(code+' '+EXIT42),allow_linux_runtime=True)
    def test_equal_and_conflicting_control_flow_joins(self):
        # Equal constants retain singleton guards; conflicting finite target
        # sets require checked dispatch, never branch prediction.
        same='31c9 7407 b812100000 eb05 b812100000 ffe0 '+EXIT42
        self.assertEqual(ir_eval(lift_image(image(same),allow_linux_runtime=True)).status,42)
        different='31c9 7407 b812100000 eb05 b81e100000 ffe0 '+EXIT42+' '+EXIT42
        dispatched=lift_image(image(different),allow_linux_runtime=True)
        self.assertEqual(ir_eval(dispatched).status,42)
        self.assertTrue(any(b.key.pc>=0x7e000000 for b in dispatched.blocks))
    def test_register_constant_invariants(self):
        f=Facts(track_constants=True).put('r14',0x1234_5678_0000_0000)
        self.assertEqual(f.put('r14',0x1234,w=32).value('r14'),0x1234)
        self.assertEqual(f.put('r14',0xab,w=8,lsb=8).value('r14'),0x1234_5678_0000_ab00)
        self.assertEqual(f.join(f).value('r14'),f.value('r14'))
        self.assertIsNone(f.join(f.put('r14',1)).value('r14'))
        self.assertIsNone(f.put('r14').value('r14'))
        self.assertIsNone(f.forget('r14').value('r14'))
        self.assertIsNone(f.put('rsp',0x4000).value('rsp'))
        self.assertIsNone(Facts().put('r14',42).value('r14'))
    def test_native_owned_jmp_and_call(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(t) for t in ('as','ld')):
            self.skipTest('native Linux x86-64 binutils required')
        asm="""\
.global _start
.text
_start:
    mov $jump,%eax
    jmp *%rax
    ud2
jump:
    mov $40,%edi
    lea leaf(%rip),%r14
    call *%r14
    mov $60,%eax
    syscall
leaf:
    add $2,%edi
    ret
.section .note.GNU-stack,"",@progbits
"""
        with tempfile.TemporaryDirectory() as td:
            src,obj,elf=(Path(td)/name for name in ('fixture.S','fixture.o','owned-singleton'))
            src.write_text(asm)
            for cmd in (['as','--64','-o',obj,src],['ld','-m','elf_x86_64','-static','-s','--build-id=none','-o',elf,obj]):
                subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
            img=load_supported_elf(elf)
            with self.assertRaises(Unsupported):lift_image(img)
            p=lift_image(img,allow_linux_runtime=True)
            terms=[type(b.terminator) for b in p.blocks if b.effects and type(b.effects[-1]) is ir.CheckTarget]
            self.assertCountEqual(terms,(ir.Goto,ir.Call))
            result=ir_eval(p)
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(42,b'',b'',None))
            from chimera.dbt import execute
            from chimera.__main__ import translate,verify_target
            for shared in (False,True):
                j=execute(p,allow_linux_runtime=True,shared_engine=shared)
                self.assertEqual((j.status,j.stdout,j.stderr,j.fault),(42,b'',b'',None))
            for target in ('x86_64','aarch64','riscv64'):
                emu=[] if target=='x86_64' else [shutil.which('qemu-'+target)]
                self.assertTrue(not emu or emu[0]);dst=Path(td)/target
                translate(elf,dst,target,allow_linux_runtime=True);verify_target(dst,target)
                a=subprocess.run([*emu,str(dst)],capture_output=True,timeout=10)
                self.assertEqual((a.returncode,a.stdout,a.stderr),(42,b'',b''))
if __name__=='__main__':unittest.main()
