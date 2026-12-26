"""Trap diagnostics: guest HLT, unimplemented instructions and unimplemented
services are separate classes end to end (lifter, IR, reference, DBT, C)."""
from dataclasses import replace
import unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_X
from chimera.x86_lifter import lift_x86_image,Unsupported,Unimplemented
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera import dbt
from chimera.c_lowerer import emit_c

def image(code):
    payload=bytes.fromhex(code)
    return ElfImage(0x1000,(Segment(0x1000,payload,len(payload),PF_R|PF_X),))

# allow_unsupported_traps exists on the x86 lifter entry, not on the generic wrapper.
def lift(code,**options):
    return lift_x86_image(image(code),allow_linux_runtime=True,**options)

class TrapDiagnostics(unittest.TestCase):
    def test_unimplemented_instruction_is_structured(self):
        # fldz (d9ee) has no implementation: strict mode fails with structured info.
        with self.assertRaises(Unimplemented) as caught:
            lift('d9ee')
        self.assertEqual((caught.exception.kind,caught.exception.pc,caught.exception.text),
                         ('instruction',0x1000,'fldz'))
    def test_opt_in_trap_is_never_a_guest_hlt(self):
        p=lift('d9ee f4',allow_unsupported_traps=True)
        kinds=[type(b.terminator) for b in p.blocks]
        self.assertIn(ir.UnimplementedTrap,kinds);self.assertIn(ir.GuestTrap,kinds)
        trap=next(b for b in p.blocks if type(b.terminator) is ir.UnimplementedTrap)
        self.assertEqual((trap.terminator.kind,trap.terminator.pc,trap.terminator.text),
                         ('instruction',0x1000,'fldz'))
        self.assertEqual(trap.effects,())
        result=ir_eval(p)
        self.assertEqual(result.status,124)
        self.assertIn(b'CHIMERA: unimplemented instruction at guest 0x1000: fldz',result.stderr)
        # Validation requires the Linux runtime and an empty effect list.
        with self.assertRaises(ir.InvalidIR):ir.validate(replace(p,linux_runtime=False))
        block=next(b for b in p.blocks if type(b.terminator) is ir.UnimplementedTrap)
        with self.assertRaises(ir.InvalidIR):
            ir.validate(replace(p,blocks=tuple(replace(b,effects=(ir.WriteReg('rax',ir.Const(1,64)),)) if b is block else b for b in p.blocks)))
    def test_guest_hlt_keeps_its_own_class(self):
        p=lift('f4')
        self.assertEqual(len([b for b in p.blocks if type(b.terminator) is ir.GuestTrap]),1)
        self.assertEqual([b for b in p.blocks if type(b.terminator) is ir.UnimplementedTrap],[])
        result=ir_eval(p)
        self.assertEqual((result.status,result.fault), (125,'guest HLT trap'))
    def test_unimplemented_service_names_the_syscall(self):
        # eax=8 (lseek) then syscall: statically resolved, not in the admitted set.
        with self.assertRaises(Unimplemented) as caught:
            lift('b808000000 0f05')
        exc=caught.exception
        self.assertEqual((exc.kind,exc.pc,exc.text),('service',0x1005,'syscall 8 (lseek)'))
        p=lift('b808000000 0f05',allow_unsupported_traps=True)
        trap=next(b for b in p.blocks if type(b.terminator) is ir.UnimplementedTrap)
        self.assertEqual((trap.terminator.kind,trap.terminator.text),('service','syscall 8 (lseek)'))
        result=ir_eval(p)
        self.assertEqual(result.status,124)
        self.assertIn(b'unimplemented service at guest 0x1005: syscall 8 (lseek)',result.stderr)
    def test_dbt_separates_the_classes(self):
        p=lift('d9ee f4',allow_unsupported_traps=True)
        result=dbt.execute(p,allow_linux_runtime=True)
        self.assertEqual((result.status,result.fault),(124,'unimplemented instruction at guest 0x1000: fldz'))
        h=lift('f4')
        result=dbt.execute(h,allow_linux_runtime=True)
        self.assertEqual((result.status,result.fault),(125,'guest HLT trap'))
    def test_c_lowerer_prints_the_same_message(self):
        p=lift('d9ee f4',allow_unsupported_traps=True)
        source=emit_c(p)
        self.assertIn('_exit(124);',source)
        self.assertIn('unimplemented instruction at guest 0x1000: fldz',source)
        # The guest HLT in the same program keeps its own message and status.
        self.assertIn('CHIMERA: guest HLT trap',source);self.assertIn('_exit(125);',source)

if __name__=='__main__':unittest.main()
