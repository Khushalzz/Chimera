"""Binary instruction regressions for the Linux single-thread AOT profile."""
import unittest
from unittest.mock import patch
from chimera.elf import ElfImage, Segment, PF_R, PF_X
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera.x86_lifter import Unsupported, lift_x86_image


def lift(code, **options):
    payload = bytes.fromhex(code + ' b83c000000 0f05')
    image = ElfImage(0x1000, (Segment(0x1000, payload, len(payload), PF_R|PF_X),))
    return lift_x86_image(image, allow_linux_runtime=True, allow_vector=True, **options)


class Arithmetic(unittest.TestCase):
    def test_dividend_slices(self):
        for prefix in ('66', '', '48'):
            with self.subTest(prefix=prefix):
                # (1:2) / 3, inspect remainder. For all widths 2**w % 3 == 1.
                p = lift('b802000000 ba01000000 b903000000 '+prefix+'f7f1 89d7')
                self.assertEqual(ir_eval(p).status, 0)
                ops = [op for b in p.blocks for op in b.effects if isinstance(op, ir.Div)]
                self.assertEqual([op.out.ty for op in ops], [{'66':16,'':32,'48':64}[prefix]]*2)
        with self.assertRaisesRegex(Unsupported, 'DIV width'):
            lift('b801000000 b901000000 f6f1 89c7')

    def test_adc_sbb_and_shift(self):
        # cmp sets CF. Consume carry then inspect result and flags with SETcc.
        for op, want in (
                ('19c0 89c7', 255),   # sbb eax,eax
                ('19c0 0f92c0 0fb6f8', 1),
                ('b87f000000 1400 0f90c0 0fb6f8', 1), # adc al,0
                ('b880000000 1c00 0f90c0 0fb6f8', 1), # sbb al,0
                ('b980000000 51 59 d3e0 0f92c0 0fb6f8', 1),
                ('b921000000 51 59 b800000080 d3e0 0f92c0 0fb6f8', 1)):
            with self.subTest(op=op):
                self.assertEqual(ir_eval(lift('31c0 83f801 '+op)).status, want)

    def test_scalar_memory_widths(self):
        # Store at [rsp-4] and [rsp-8] against the very end of mapped memory.
        for store,load in (('660f7e4424fc','660f6e4424fc'),
                           ('660fd64424f8','f30f7e4424f8')):
            p = lift('b82a000000 660f6ec0 '+store+' '+load+' 660f7ec7')
            self.assertEqual(ir_eval(p).status, 42)


class Analysis(unittest.TestCase):
    def test_deep_chain_and_budgets(self):
        code = 'e80a000000 bf2a000000 e9' + (6*12+1).to_bytes(4,'little').hex()
        code += 'e801000000 c3 '*12+'c3'
        p = lift(code)
        self.assertEqual(max(len(b.key.context) for b in p.blocks), 13)
        self.assertEqual(ir_eval(p).status, 42)
        with patch('chimera.x86_lifter.MAX_TRANSFERS', 4), self.assertRaisesRegex(Unsupported,'transfer limit'):
            lift(code)
        with self.assertRaisesRegex(Unsupported,'recursive continuation'):
            lift('e8fbffffff')

    def test_traps_are_opt_in_and_terminal(self):
        with self.assertRaisesRegex(Unsupported,'instruction unsupported'):
            lift('d9ee')  # fldz
        p = lift('d9ee', allow_unsupported_traps=True)
        self.assertEqual(len(p.blocks), 1)
        self.assertIsInstance(p.blocks[0].terminator, ir.UnimplementedTrap)
        self.assertEqual(p.blocks[0].terminator.text, 'fldz')
        self.assertEqual(ir_eval(p).status, 124)
        with self.assertRaisesRegex(Unsupported,'undefined'):
            lift('89c7', allow_unsupported_traps=True)
