import unittest
from chimera.elf import Segment, PF_R, PF_W, PF_X
from chimera.memory import GuestMemory, MemoryFault, STACK_SIZE, STACK_TOP

class GuestMemoryTests(unittest.TestCase):
    def setup_memory(self,stack=False):
        return GuestMemory([Segment(0x1000,b'ab',8,PF_R|PF_W), Segment(0x2000,b'code',4,PF_R|PF_X)],stack=stack)
    def test_data_bss_endian(self):
        m=self.setup_memory(); self.assertEqual(m.read(0x1000,8),b'ab'+bytes(6))
        m.store_int(0x1001,4,0x12345678);self.assertEqual(m.read(0x1001,4),b'\x78\x56\x34\x12');self.assertEqual(m.load_int(0x1001,4),0x12345678)
        m.store_int(0x1000,1,-1);self.assertEqual(m.load_int(0x1000,1),255)
    def test_permissions_and_atomic_failure(self):
        m=self.setup_memory(); before=m.read(0x1000,8)
        for address,blob in [(0x2000,b'X'),(0x1007,b'XY'),(0xffffffffffffffff,b'XY')]:
            with self.assertRaises(MemoryFault):m.write(address,blob)
            self.assertEqual(m.read(0x1000,8),before)
        with self.assertRaises(MemoryFault):m.load_int(0x2003,2)
        m=GuestMemory([Segment(0x1000,b'x',1,PF_W)])
        with self.assertRaises(MemoryFault):m.read(0x1000,1)
    def test_overlap_bounds_and_wx(self):
        for entries in [[Segment(10,b'a',4,PF_R),Segment(13,b'b',2,PF_R)], [Segment((1<<64)-1,b'a',2,PF_R)], [Segment(10,b'a',1,PF_W|PF_X)]]:
            with self.subTest(entries=entries):
                with self.assertRaises(MemoryFault):GuestMemory(entries)
    def test_stack(self):
        m=self.setup_memory(stack=True); self.assertEqual(m.rsp,STACK_TOP)
        with self.assertRaises(MemoryFault):m.pop64()
        m.push64(0xfedcba9876543210);m.push64(42);self.assertEqual(m.rsp,STACK_TOP-16)
        self.assertEqual(m.pop64(),42);self.assertEqual(m.pop64(),0xfedcba9876543210);self.assertEqual(m.rsp,STACK_TOP)
        m.rsp=STACK_TOP-STACK_SIZE
        with self.assertRaises(MemoryFault):m.push64(1)
        self.assertEqual(m.rsp,STACK_TOP-STACK_SIZE)
    def test_cross_region_refusal(self):
        m=GuestMemory([Segment(0x1000,b'ab',2,PF_R|PF_W),Segment(0x1002,b'cd',2,PF_R|PF_W)])
        with self.assertRaises(MemoryFault):m.write(0x1001,b'XY')
        self.assertEqual(m.read(0x1000,2)+m.read(0x1002,2),b'abcd')
if __name__=='__main__':unittest.main()
