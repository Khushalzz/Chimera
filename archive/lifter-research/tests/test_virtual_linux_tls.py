from types import SimpleNamespace
import unittest
from chimera.elf import Segment,PF_R,PF_W
from chimera.memory import GuestMemory,MemoryFault
from chimera.virtual_linux_tls import *

def template(**changes):
    attrs=dict(vaddr=0x400080,file_offset=0x80,filesz=3,memsz=16,align=16,image=b'ABC')
    attrs.update(changes)
    return SimpleNamespace(**attrs)

class VirtualLinuxTLSTests(unittest.TestCase):
    def test_template_and_checked_fs(self):
        seg=template_segment(template(),0x1000)
        self.assertEqual(seg,(Segment(0x1000,b'ABC',16,PF_R|PF_W)))
        mem=GuestMemory([seg,Segment(0x2000,b'',16,PF_R|PF_W),Segment(0x3000,b'abcdefgh',8,PF_R)])
        s=VirtualLinuxTLS(mem)
        self.assertEqual(mem.read(0x1000,16),b'ABC'+bytes(13))
        with self.assertRaises(MemoryFault):s.read_fs(0,1)
        self.assertEqual(s.arch_prctl(ARCH_SET_FS,0x1002),0)
        self.assertEqual(s.read_fs(-2,2),0x4241)
        self.assertEqual(s.read_fs(0,1),0x43)
        self.assertEqual(s.read_fs(1,4),0)
        self.assertEqual(s.arch_prctl(ARCH_GET_FS,0x2000),0)
        self.assertEqual(mem.load_int(0x2000,8),0x1002)
        self.assertEqual(s.arch_prctl(ARCH_GET_FS,0x3000),EFAULT)
        self.assertEqual(mem.read(0x3000,8),b'abcdefgh')
        self.assertEqual(s.arch_prctl(ARCH_GET_FS,0x200c),EFAULT)
        self.assertEqual(mem.read(0x2008,8),bytes(8))
        self.assertEqual(s.arch_prctl(ARCH_SET_FS,0x9000),EFAULT)
        self.assertEqual(s.arch_prctl(ARCH_SET_FS,USER_LIMIT),EINVAL)
        self.assertEqual(s.arch_prctl(0x1001,0x2000),EINVAL)
        self.assertEqual(s.fs_base,0x1002)
        for offset,width in ((-0x1003,1),(1<<47,8),(13,2),(0,3),(1<<64,1)):
            with self.assertRaises(MemoryFault):s.read_fs(offset,width)
        self.assertEqual(s.arch_prctl(ARCH_SET_FS,0),0)
        with self.assertRaises(MemoryFault):s.read_fs(0,1)

    def test_template_rejects_invalid_metadata(self):
        for desc,dest in ((template(filesz=4),0x1000),(template(memsz=2),0x1000),
                          (template(align=3),0x1000),(template(align=32,vaddr=0x400081),0x1000),
                          (template(memsz=MAX_TLS+1),0x1000),(template(),USER_LIMIT-8),
                          (template(),0x1001),(template(image=bytearray(b'ABC')),0x1000)):
            with self.assertRaises(ValueError):template_segment(desc,dest)

    def test_deterministic_tid_registration_never_writes(self):
        mem=GuestMemory([Segment(0x1000,b'ABCDEFGH',8,PF_R|PF_W),
                         Segment(0x2000,b'ABCD',4,PF_R)])
        s=VirtualLinuxTLS(mem)
        self.assertEqual(s.set_tid_address(0x1000),FIXTURE_TID)
        self.assertEqual(s.set_tid_address(0x1006),EFAULT)
        self.assertEqual(s.set_tid_address(0x2000),EFAULT)
        self.assertEqual(s.set_tid_address(0x3000),EFAULT)
        self.assertEqual(s.clear_child_tid,0x1000)
        self.assertEqual(mem.read(0x1000,8),b'ABCDEFGH')
        self.assertEqual(s.set_tid_address(0),FIXTURE_TID)
        self.assertEqual(s.clear_child_tid,0)
        self.assertEqual(VirtualLinuxTLS(mem).set_tid_address(0),FIXTURE_TID)
