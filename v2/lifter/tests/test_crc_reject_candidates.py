"""Concrete negative regressions for rejected model-proposed CRC candidates.

These are known-answer/counterexample checks, not solver-equivalence proofs.
"""
import unittest
from chimera.crc_contract import (CASTAGNOLI,CRCContract,UnsupportedCRC,MASK32,
                                  byte_table,checksum,step_bitwise,step_table)

BAD_POLY=0x1454F4CD

def rejected_polynomial_step(state,byte):
    """Incorrect model-proposed reflected polynomial, negative fixture only."""
    state^=byte
    for _ in range(8):
        state=(state>>1)^(BAD_POLY if state&1 else 0)
    return state

class TestRejectCRCCandidates(unittest.TestCase):
    def test_wrong_castagnoli_polynomial_known_answer(self):
        with self.assertRaises(UnsupportedCRC):CRCContract('castagnoli',BAD_POLY)
        with self.assertRaises(UnsupportedCRC):byte_table(BAD_POLY)
        state=MASK32
        for byte in b'123456789':state=rejected_polynomial_step(state,byte)
        wrong=state^MASK32
        self.assertEqual(wrong,0xFCDDC0E0)
        self.assertEqual(checksum(CASTAGNOLI,b'123456789'),0xE3069283)
        self.assertNotEqual(wrong,0xE3069283)

    def test_wrong_msb_shifted_index_even_with_correct_table(self):
        state,byte=0x12345678,0xA5
        table=byte_table(CASTAGNOLI.reflected_polynomial)
        good_index=(state^byte)&255
        bad_index=((state<<24)^byte)&255
        self.assertEqual((good_index,bad_index),(0xDD,0xA5))
        good=step_bitwise(CASTAGNOLI,state,byte)
        wrong=(state>>8)^table[bad_index]
        self.assertEqual(good,0x6CE9992E)
        self.assertEqual(step_table(CASTAGNOLI,state,byte),good)
        self.assertEqual(wrong,0x97A895EC)
        self.assertNotEqual(wrong,good)

    def test_wrong_table_row_and_index_combined(self):
        state,byte=0x12345678,0xA5
        bad_index=((state<<24)^byte)&255
        wrong_row=((bad_index<<24)^BAD_POLY)&MASK32
        wrong=(state>>8)^wrong_row
        self.assertEqual(wrong_row,0xB154F4CD)
        self.assertNotEqual(wrong_row,byte_table(CASTAGNOLI.reflected_polynomial)[bad_index])
        self.assertEqual(wrong,0xB146C09B)
        self.assertNotEqual(wrong,step_bitwise(CASTAGNOLI,state,byte))

if __name__=='__main__':unittest.main()
