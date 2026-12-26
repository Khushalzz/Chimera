"""Mandatory source-binary -> generated ARM ELF -> native x86 round trip."""
import hashlib,tempfile,subprocess,shutil,unittest,platform
from pathlib import Path
from chimera.__main__ import translate,verify_target
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.ir.reference import ir_eval
FIX=Path(__file__).parent/'fixtures'/'roundtrip.c'
def run(args):return subprocess.run([str(a) for a in args],capture_output=True,timeout=240)
class RoundTrip(unittest.TestCase):
    def test_actual_generated_binary_roundtrip(self):
        if platform.machine() not in ('x86_64','amd64') or not shutil.which('gcc'):self.skipTest('native x86-64 GCC required')
        qemu=shutil.which('qemu-aarch64')
        if not qemu:self.skipTest('independent intermediate ARM oracle missing')
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);original=d/'original.x86';arm=d/'intermediate.arm';second=d/'roundtrip.x86'
            p=run(['gcc','-O2','-ffreestanding','-fno-builtin','-nostdlib','-static','-fno-pie','-no-pie','-fno-stack-protector','-Wl,-e,_start','-Wl,--build-id=none','-s','-o',original,FIX]);self.assertEqual(p.returncode,0,p.stderr)
            a=run([original]);expected=(a.returncode,a.stdout,a.stderr);self.assertEqual(expected,(42,b'CHIMERA roundtrip\n',b''))
            verify_target(original,'x86_64');translate(original,arm,'aarch64',freestanding=True);verify_target(arm,'aarch64')
            self.assertNotEqual(hashlib.sha256(original.read_bytes()).hexdigest(),hashlib.sha256(arm.read_bytes()).hexdigest())
            # Re-decode actual emitted ARM ELF, not retained original IR/source.
            image=load_supported_elf(arm);self.assertEqual(image.machine,183)
            program=lift_image(image);self.assertEqual(program.entry.pc,image.entry)
            r=ir_eval(program);self.assertEqual((r.status,r.stdout,r.stderr),expected)
            # QEMU is solely an independent oracle on the intermediate native ARM output.
            oracle=run([qemu,arm]);self.assertEqual((oracle.returncode,oracle.stdout,oracle.stderr),expected)
            translate(arm,second,'x86_64');verify_target(second,'x86_64')
            p=run([second]);self.assertEqual((p.returncode,p.stdout,p.stderr),expected)
if __name__=='__main__':unittest.main()
