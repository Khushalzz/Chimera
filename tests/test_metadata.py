import io,struct,tempfile,unittest,zipfile
from pathlib import Path
from chimera.metadata import classify_binary,MetadataError
class MetadataTests(unittest.TestCase):
    def classify(self,data):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'fixture';path.write_bytes(data);return classify_binary(path)
    def test_elf64(self):
        ident=b'\x7fELF\x02\x01\x01'+bytes(9)
        elf=struct.pack('<16sHHIQQQIHHHHHH',ident,2,62,1,0,0,0,0,64,56,0,64,0,0)
        m=self.classify(elf);self.assertEqual((m.format,m.architectures,m.bits,m.endian),('ELF',('x86_64',),64,'little'))
        self.assertIn('OS unspecified',m.abi)
        with self.assertRaises(MetadataError):self.classify(elf[:50])
    def test_pe64(self):
        dos=bytearray(64);dos[:2]=b'MZ';struct.pack_into('<I',dos,60,64)
        coff=b'PE\0\0'+struct.pack('<HHIIIHH',0x8664,1,0,0,0,112,2)
        opt=bytearray(112);struct.pack_into('<H',opt,0,0x20b);struct.pack_into('<H',opt,68,3)
        blob=bytes(dos)+coff+bytes(opt)+bytes(40)
        m=self.classify(blob);self.assertEqual((m.format,m.architectures,m.bits,m.kind),('PE',('x86_64',),64,'executable'))
        with self.assertRaises(MetadataError):self.classify(blob[:-1])
    def test_thin_and_fat_mach(self):
        thin=lambda cpu:struct.pack('<8I',0xfeedfacf,cpu,0,2,0,0,0,0)
        arm=thin(0x0100000c);amd=thin(0x01000007)
        self.assertEqual(self.classify(arm).architectures,('aarch64',))
        fat=struct.pack('>2I',0xcafebabe,2)+struct.pack('>5I',0x0100000c,0,64,32,0)+struct.pack('>5I',0x01000007,0,96,32,0)
        fat=fat.ljust(64,b'\0')+arm+amd
        self.assertEqual(self.classify(fat).architectures,('aarch64','x86_64'))
        with self.assertRaises(MetadataError):self.classify(fat[:-1])
    def test_apk_metadata_only(self):
        def zipped(manifest):
            b=io.BytesIO()
            with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:
                if manifest:z.writestr('AndroidManifest.xml',b'opaque synthetic manifest')
                z.writestr('lib/arm64-v8a/libdemo.so',b'opaque bytes')
                z.writestr('lib/x86_64/libdemo.so',b'opaque bytes')
            return b.getvalue()
        m=self.classify(zipped(True));self.assertEqual(m.format,'APK');self.assertEqual(m.architectures,('aarch64','x86_64'))
        for bad in (zipped(False),zipped(True)[:-1],b'hello'):
            with self.subTest(bad=bad[:16]):
                with self.assertRaises(MetadataError):self.classify(bad)
if __name__=='__main__':unittest.main()
