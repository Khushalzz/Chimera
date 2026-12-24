"""Original authored leaf functions compared with generated machine code."""
from pathlib import Path
import platform,struct,subprocess,shutil,tempfile,unittest
from chimera.__main__ import compiler_for,verify_target
from chimera.leaf_x86 import lift_x86
from chimera.aarch64 import lift_aarch64
from chimera.jit import backend_status,compile_program,emit_object
ROOT=Path(__file__).resolve().parents[1]
FIX=Path(__file__).parent/'fixtures'
def run(cmd):
    return subprocess.run([str(x) for x in cmd],capture_output=True,cwd=ROOT,timeout=180)
def text_section(blob):
    # Test-only extractor for our own compiler-generated ELF64 relocatable fixture.
    assert blob[:7]==b'\x7fELF\x02\x01\x01'
    shoff=struct.unpack_from('<Q',blob,40)[0]
    shentsize,count,strings=struct.unpack_from('<HHH',blob,58)
    assert shentsize==64 and count and strings<count
    headers=[struct.unpack_from('<IIQQQQIIQQ',blob,shoff+i*64) for i in range(count)]
    h=headers[strings];names=blob[h[4]:h[4]+h[5]]
    for h in headers:
        if names[h[0]:].split(b'\0',1)[0]==b'.text':return blob[h[4]:h[4]+h[5]]
    raise AssertionError('missing .text')
class NativeLeafTests(unittest.TestCase):
    def test_linked_object_matrix(self):
        ok,reason=backend_status()
        if not ok:self.skipTest(reason)
        if platform.machine() not in ('x86_64','amd64'):self.skipTest('fixture matrix requires x86_64 Linux host')
        qemus={t:shutil.which('qemu-'+t) for t in ('aarch64','riscv64')}
        if not all(qemus.values()):self.skipTest('cross target QEMU-user unavailable')
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);programs={};originals={}
            for src,fixture,lifter in [('x86_64','leaf_x86.S',lift_x86),('aarch64','leaf_arm.S',lift_aarch64)]:
                cc=compiler_for(src);obj=d/(src+'-ref.o');exe=d/(src+'-ref')
                p=run([*cc,'-c',FIX/fixture,'-o',obj]);self.assertEqual(p.returncode,0,p.stderr)
                programs[src]=lifter(text_section(obj.read_bytes()))
                p=run([*cc,'-static',FIX/'leaf_driver.c',obj,'-o',exe]);self.assertEqual(p.returncode,0,p.stderr)
                verify_target(exe,src)
                p=run(([qemus[src]] if src in qemus else [])+[exe]);self.assertEqual(p.returncode,0,p.stderr)
                originals[src]=p.stdout
            self.assertEqual(originals['x86_64'],originals['aarch64'])
            for src,program in programs.items():
                # JIT host-native callable against independent arithmetic oracle.
                f=compile_program(program);s=0x12345678abcdef00;mask=(1<<64)-1;outputs=[]
                for _ in range(128):
                    s=(s*6364136223846793005+1)&mask;a=s
                    s=(s*6364136223846793005+1)&mask;b=s
                    outputs.append(f'{f(a,b):016x}\n')
                self.assertEqual(''.join(outputs).encode(),originals[src])
                for dst in ('x86_64','aarch64','riscv64'):
                    with self.subTest(source=src,target=dst):
                        obj=d/(src+'-'+dst+'.o');exe=d/(src+'-'+dst)
                        obj.write_bytes(emit_object(program,dst));cc=compiler_for(dst)
                        p=run([*cc,'-static',FIX/'leaf_driver.c',obj,'-o',exe]);self.assertEqual(p.returncode,0,p.stderr)
                        verify_target(exe,dst);p=run(([qemus[dst]] if dst in qemus else [])+[exe])
                        self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(p.stdout,originals[src])
if __name__=='__main__':unittest.main()
