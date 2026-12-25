"""Known CMP/TEST branches prune only with exact runtime check."""
from dataclasses import replace
import unittest
from chimera.elf import ElfImage,Segment,PF_R,PF_X
from chimera.lift import lift_image
from chimera.x86_lifter import Facts,Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

EXIT42='bf2a000000 b83c000000 0f05'
def image(code):
    payload=bytes.fromhex(code)
    return ElfImage(0x1000,(Segment(0x1000,payload,len(payload),PF_R|PF_X),))
class ConstantBranchTests(unittest.TestCase):
    def test_musl_shape_equal_cmp_jae_guard(self):
        # mov ebx,0x1000000; cmp rbx,0x1000000; jae success.
        # Untaken memory-indirect call is not admitted or decoded.
        img=image('bb00000001 4881fb00000001 7302 ff13 '+EXIT42)
        with self.assertRaises(Unsupported):lift_image(img)
        p=lift_image(img,allow_linux_runtime=True)
        guard=next(b for b in p.blocks if b.effects and type(b.effects[-1]) is ir.CheckTarget)
        self.assertEqual(guard.terminator,ir.Goto(ir.Key(0x1010)))
        self.assertEqual(type(guard.effects[-2]),ir.Select)
        self.assertNotIn(0x100e,{b.key.pc for b in p.blocks})
        self.assertEqual(ir_eval(p).status,42)
        # Deliberately mutate the internally admitted producer only, not the
        # proven branch or check. Runtime must fault instead of taking either edge.
        first=next(b for b in p.blocks if b.key==p.entry)
        changed=replace(first,effects=(replace(first.effects[0],src=ir.Const(0,32)),))
        broken=replace(p,blocks=tuple(changed if b.key==first.key else b for b in p.blocks))
        result=ir_eval(broken)
        self.assertEqual((result.status,result.fault),(125,'guest indirect target mismatch'))
    def test_known_false_and_test_flags(self):
        img=image('b801000000 85c0 740c '+EXIT42+' 0f0b')
        with self.assertRaises(Unsupported):lift_image(img)
        p=lift_image(img,allow_linux_runtime=True)
        self.assertEqual(ir_eval(p).status,42)
        self.assertTrue(any(type(op) is ir.CheckTarget for b in p.blocks for op in b.effects))
    def test_conflicting_join_and_unknown_or_invalidated_inputs(self):
        # Unknown XOR flags force exploration of both predecessors. Each CMP
        # yields a different ZF, so no single branch outcome may be assumed.
        conflict='31c9 740a b801000000 83f801 eb08 b802000000 83f801 7402 ff13 '+EXIT42
        unknown='4885e4 7402 ff13 '+EXIT42  # RSP value not tracked statically
        invalidated='b800000000 83f800 83c001 7402 ff13 '+EXIT42
        for code in (conflict,unknown,invalidated):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image(code),allow_linux_runtime=True)
    def test_cf_known_preserved_through_inc(self):
        code='b800000000 bb00000001 4881fb00000001 ffc0 7302 ff13 '+EXIT42
        self.assertEqual(ir_eval(lift_image(image(code),allow_linux_runtime=True)).status,42)
    def test_facts_keep_flag_definedness_distinct(self):
        a=Facts(track_constants=True).with_flags({'CF','ZF'},(('CF',False),('ZF',True)))
        b=a.with_flags({'CF','ZF'},(('CF',False),('ZF',False)))
        joined=a.join(b)
        self.assertEqual(joined.flags,{'CF','ZF'})
        self.assertIs(joined.flag_value('CF'),False);self.assertIsNone(joined.flag_value('ZF'))
        self.assertIsNone(a.with_flags({'CF'}).flag_value('CF'))
        self.assertIs(a.put('r14',42).flag_value('ZF'),True)
        self.assertIsNone(Facts().with_flags({'CF'},(('CF',False),)).flag_value('CF'))
if __name__=='__main__':unittest.main()
