import struct
import tempfile
import unittest
from pathlib import Path
from chimera.elf import load_elf

HDR = struct.Struct('<16sHHIQQQIHHHHHH')
PHDR = struct.Struct('<IIQQQQQQ')
BASE = 0x401000

def make_elf(*, typ=2, machine=62, entry=BASE, headers=None):
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    if headers is None: headers = [(1, 5, 0x200, BASE, 0, 3, 5, 1)]
    hdr = HDR.pack(ident, typ, machine, 1, entry, 64, 0, 0, 64, 56, len(headers), 0, 0, 0)
    table = b''.join(PHDR.pack(*h) for h in headers)
    return (hdr + table).ljust(0x200, b'\0') + b'\x90\x90\xc3'

class TestElf(unittest.TestCase):
    def decode(self, blob):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'fixture'; path.write_bytes(blob)
            return load_elf(path)
    def test_read_file_and_bss_boundary(self):
        image = self.decode(make_elf()); self.assertEqual(image.entry, BASE)
        self.assertEqual(image.segments[0].memsz, 5)
        self.assertEqual(image.read_exec(BASE, 20), b'\x90\x90\xc3')
        self.assertEqual(image.read_exec(BASE+2,20), b'\xc3')
        for addr in [BASE-1, BASE+3, BASE+5]:
            with self.assertRaises(ValueError): image.read_exec(addr,1)
    def test_reject_unsupported_and_truncated(self):
        for blob in [b'bad', make_elf()[:100], make_elf(typ=3), make_elf(machine=183), make_elf(entry=BASE+3),make_elf(headers=[(1,4,0x200,BASE,0,3,5,1)]),make_elf(headers=[(1,5,0x200,BASE,0,3,5,1),(2,0,0,0,0,0,0,1)]),make_elf(headers=[(1,7,0x200,BASE,0,3,5,1)])]:
            with self.subTest(blob=blob[:64]):
                with self.assertRaises(ValueError): self.decode(blob)
    def test_reject_invalid_bounds(self):
        for headers in [[(1,5,0x200,BASE,0,3,2,1)],[(1,5,0x201,BASE,0,3,3,1)],[(1,5,0x200,BASE,0,3,5,4096)],[(1,5,0x200,(1<<64)-2,0,3,5,1)],[(1,5,0x200,BASE,0,3,5,1),(1,4,0x200,BASE+4,0,3,5,1)]]:
            with self.subTest(headers=headers):
                with self.assertRaises(ValueError): self.decode(make_elf(headers=headers))

if __name__ == '__main__': unittest.main()
