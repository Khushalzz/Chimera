"""Modeled user-mode HLT fault; never execute HLT natively."""
from dataclasses import replace
import unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_X
from chimera.lift import lift_image
from chimera.x86_lifter import Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera import dbt

def image(code):
    payload=bytes.fromhex(code)
    return ElfImage(0x1000,(Segment(0x1000,payload,len(payload),PF_R|PF_X),))

class GuestTrapTests(unittest.TestCase):
    def test_taken_and_untaken_branch(self):
        for opcode,status in (('75',125),('74',42)):
            # RSP is deliberately not statically constant; both paths are admitted.
            # HLT has no successor even
            # though unsupported UD2 bytes immediately follow it.
            img=image('4885e4 '+opcode+'0c bf2a000000 b83c000000 0f05 f4 0f0b')
            with self.subTest(opcode=opcode):
                with self.assertRaises(Unsupported):lift_image(img)
                p=lift_image(img,allow_linux_runtime=True)
                traps=[b for b in p.blocks if type(b.terminator) is ir.GuestTrap]
                self.assertEqual(len(traps),1);self.assertEqual(traps[0].effects,())
                self.assertNotIn(traps[0].key.pc+1,{b.key.pc for b in p.blocks})
                r=ir_eval(p)
                self.assertEqual((r.status,r.stdout),(status,b''))
                if status==125:self.assertEqual((r.fault,r.stderr),('guest HLT trap',b'CHIMERA: guest HLT trap\n'))
                else:self.assertEqual((r.fault,r.stderr),(None,b''))
                with self.assertRaises(dbt.DBTUnsupported):dbt.admit(p)
                for shared in (False,True):
                    j=dbt.execute(p,allow_linux_runtime=True,shared_engine=shared)
                    self.assertEqual((j.status,j.stdout,j.stderr,j.fault),(r.status,r.stdout,r.stderr,r.fault))
    def test_exact_and_disabled(self):
        p=lift_image(image('f4'),allow_linux_runtime=True)
        self.assertEqual(ir_eval(p).status,125)
        with self.assertRaises(ir.InvalidIR):ir.validate(replace(p,linux_runtime=False))
        with self.assertRaises(ir.InvalidIR):
            ir.validate(replace(p,blocks=(replace(p.blocks[0],effects=(ir.WriteReg('rax',ir.Const(1,64)),)),)))
        for code in ('66f4','f3f4','48f4','fa','fb','0f0b'):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image(code),allow_linux_runtime=True)
if __name__=='__main__':unittest.main()
