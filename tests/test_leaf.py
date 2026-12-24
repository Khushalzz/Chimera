import struct,unittest,random,tempfile,subprocess,sys,json
from pathlib import Path
from chimera.leaf_x86 import lift_x86
from chimera.aarch64 import lift_aarch64
from chimera.ir import evaluate
from chimera.jit import backend_status,compile_program,emit_object
class LeafTests(unittest.TestCase):
    def test_x86(self):
        fixtures=[('48 89 f8 48 01 f0 c3',(10,32),42),('89 f8 01 f0 c3',(0xffffffff,2),1),('31 c0 c3',(),0),('48 89 f8 48 83 c0 ff c3',(0,),0xffffffffffffffff),('48 c7 c0 ff ff ff ff c3',(),0xffffffffffffffff),('b8 ff ff ff ff c3',(),0xffffffff),('48 89 f8 48 c1 e0 ff c3',(1,),1<<63),('48 89 f8 48 d1 e0 c3',(21,),42),('48 89 f8 48 c1 f8 3f c3',(1<<63,),0xffffffffffffffff),('48 89 f8 48 f7 d0 48 f7 d8 c3',(41,),42)]
        for code,args,expected in fixtures:
            with self.subTest(code=code):self.assertEqual(evaluate(lift_x86(bytes.fromhex(code),len(args)),args),expected)
    def test_x86_reject(self):
        for code,argc in [('48 8b 07 c3',1),('48 89 fb c3',1),('48 89 f8 48 d3 e0 c3',1),('c3 90',0),('c3',0),('48 01 f0 c3',2),('48 89 f8 75 fc c3',1),('48 89 f8',1),('66 89 f8 c3',1),('48 89 f8 c2 08 00',1)]:
            with self.subTest(code=code):
                with self.assertRaises(ValueError):lift_x86(bytes.fromhex(code),argc)
    def test_aarch64(self):
        for word,a,b,expected in [(0x8b010000,12,7,19),(0xcb010000,12,7,5),(0xca010000,12,7,11),(0x8a010000,12,7,4),(0xaa010000,12,7,15),(0xaa0103e0,12,7,7),(0x0b010000,0xffffffff,2,1)]:
            p=lift_aarch64(struct.pack('<II',word,0xd65f03c0));self.assertEqual(evaluate(p,(a,b)),expected)
    def test_arm_reject(self):
        for data in [b'',b'\x00',struct.pack('<I',0x8b010000),struct.pack('<II',0xd65f03c0,0xd65f03c0),*[struct.pack('<II',word,0xd65f03c0) for word in (0xd65f0020,0x8b010400,0xab010000,0x910003e0,0xf9400000,0x94000000,0x8b090000)]]:
            with self.assertRaises(ValueError):lift_aarch64(data)
    def test_jit_differential_x86_and_arm(self):
        ok,reason=backend_status()
        if not ok:self.skipTest(reason)
        rng=random.Random(1337);M=(1<<64)-1
        fixtures=[(lift_x86(bytes.fromhex('48 89 f8 48 01 f0 c3')),lambda a,b:(a+b)&M),
                  (lift_aarch64(struct.pack('<II',0x8b010000,0xd65f03c0)),lambda a,b:(a+b)&M),
                  (lift_x86(bytes.fromhex('89 f8 01 f0 c3')),lambda a,b:(a+b)&0xffffffff),
                  (lift_aarch64(struct.pack('<II',0x0b010000,0xd65f03c0)),lambda a,b:(a+b)&0xffffffff)]
        for p,oracle in fixtures:
            f=compile_program(p)
            for _ in range(1000):
                a,b=rng.getrandbits(64),rng.getrandbits(64)
                self.assertEqual((f(a,b),evaluate(p,[a,b])),(oracle(a,b),oracle(a,b)))
    def test_leaf_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/'owned.bin';src.write_bytes(bytes.fromhex('48 89 f8 48 01 f0 c3'))
            cmd=[sys.executable,'-m','chimera','leaf',str(src),'--guest','x86_64','--argc','2']
            p=subprocess.run(cmd+['--args','40','2'],capture_output=True);self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(json.loads(p.stdout)['result'],42)
            ok,_=backend_status()
            if not ok:return
            p=subprocess.run(cmd+['--backend','jit','--args','40','2'],capture_output=True);self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(json.loads(p.stdout)['result'],42)
            dst=Path(tmp)/'out.o'
            p=subprocess.run(cmd+['--backend','object','--target','aarch64','--output',str(dst)],capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr);before=dst.read_bytes()
            p=subprocess.run(cmd+['--backend','object','--target','aarch64','--output',str(dst)],capture_output=True)
            self.assertNotEqual(p.returncode,0);self.assertEqual(before,dst.read_bytes())
    def test_object_target(self):
        try:import llvmlite
        except ImportError:self.skipTest('optional llvmlite unavailable')
        p=lift_x86(bytes.fromhex('48 89 f8 48 01 f0 c3'))
        for target,mach in [('x86_64',62),('aarch64',183),('riscv64',243)]:
            with self.subTest(target=target):
                obj=emit_object(p,target);self.assertEqual(struct.unpack_from('<HH',obj,16),(1,mach))
if __name__=='__main__':unittest.main()
