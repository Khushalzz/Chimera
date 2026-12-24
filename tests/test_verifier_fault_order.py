"""Benign scalar proof regressions: first-fault ordering and byte masks."""
import unittest

from chimera.ir.schema import Block, Goto, Key, ReadFlag, ReadReg, RegDecl, Value
from chimera.verify.fuzzer import evaluate_block, replay_counterexample, fuzz_equivalent
from chimera.verify.smt import COUNTEREXAMPLE, verify_equivalent

REGS = (RegDecl('rax'),)
OBS = {'live_regs': (), 'live_flags': ()}


def block(*effects):
    return Block(Key(0), effects, Goto(Key(1)))


class VerifierFaultOrderTests(unittest.TestCase):
    def test_reordered_potential_faults_not_equivalent(self):
        a = block(ReadReg(Value(0, 8), 'rax'), ReadFlag(Value(1, 'bool'), 'CF'))
        b = block(ReadFlag(Value(0, 'bool'), 'CF'), ReadReg(Value(1, 8), 'rax'))
        witness = verify_equivalent(REGS, a, b, **OBS)
        self.assertEqual(witness.status, COUNTEREXAMPLE)
        x, y = replay_counterexample(REGS, a, b, witness)
        self.assertEqual(x.fault, 'undefined guest register rax')
        self.assertEqual(y.fault, 'undefined architecture flag CF')
        concrete = fuzz_equivalent(REGS, a, b, cases=10000, seed=42, **OBS)
        self.assertEqual(concrete.status, COUNTEREXAMPLE)
        x, y = replay_counterexample(REGS, a, b, concrete)
        self.assertNotEqual(x.fault, y.fault)
        for candidate in (a, b):
            self.assertIsNone(evaluate_block(REGS, candidate, (('rax', 0, 0xff),),
                                             (('CF', False),)).fault)

    def test_byte_slice_definedness_not_equivalent(self):
        low = block(ReadReg(Value(0, 8), 'rax', 0))
        high = block(ReadReg(Value(0, 8), 'rax', 8))
        witness = verify_equivalent(REGS, low, high, **OBS)
        self.assertEqual(witness.status, COUNTEREXAMPLE)
        x, y = replay_counterexample(REGS, low, high, witness)
        self.assertEqual({x.fault, y.fault}, {None, 'undefined guest register rax'})
        for k, expected in ((0xff, (None, 'undefined guest register rax')),
                            (0xff00, ('undefined guest register rax', None))):
            actual = tuple(evaluate_block(REGS, candidate, (('rax', 0, k),), ()).fault
                           for candidate in (low, high))
            self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
