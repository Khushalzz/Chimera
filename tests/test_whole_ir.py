"""Whole-guest shared IR regression and independent reference parity."""
import platform,random,shutil,subprocess,tempfile,unittest
from pathlib import Path
from chimera.elf import load_elf
from chimera.ir.schema import *
from chimera.ir.reference import ir_eval,alu_flags
from chimera.x86_lifter import lift_x86_image
from chimera.lift import Unsupported
from chimera.c_lowerer import emit_c
FIXTURES=Path(__file__).parent/'fixtures'
POSITIVE=[('exit42',(42,b'')),('loop',(42,b'')),('write',(0,b'CHIMERA AOT\n')),('memory',(42,b'XOT\n')),('memory_index',(42,b'')),('nested_call',(42,b'')),('reused_call',(42,b'')),('stack_nested',(42,b'')),('stack_rsp',(42,b'')),('logical',(42,b'')),('call_facts',(42,b'')),('call_noreturn',(17,b''))]
class Flags(unittest.TestCase):
    def test_arithmetic_flags_all_widths(self):
        rng=random.Random(42)
        def signed(x,w):return x-(1<<w) if x>=1<<(w-1) else x
        for w in (8,16,32,64):
            pairs=((a,b) for a in range(256) for b in range(256)) if w==8 else ((rng.getrandbits(w),rng.getrandbits(w)) for _ in range(2000))
            m=(1<<w)-1;lo=-(1<<(w-1));hi=(1<<(w-1))-1
            for a,b in pairs:
                for op in ('add','sub'):
                    raw=a+b if op=='add' else a-b;sr=signed(a,w)+signed(b,w) if op=='add' else signed(a,w)-signed(b,w)
                    r,f=alu_flags(op,w,a,b);self.assertEqual(r,raw&m)
                    self.assertEqual((f['zero'],f['sign'],f['overflow']),(r==0,r>hi,not lo<=sr<=hi))
                    self.assertEqual(f['carry' if op=='add' else 'borrow'],raw>m if op=='add' else raw<0)
                    self.assertEqual(f['aux'],((a&15)+(b&15)>15) if op=='add' else ((a&15)<(b&15)))
                    self.assertEqual(f['parity'],sum((r>>i)&1 for i in range(8))%2==0)
class Contract(unittest.TestCase):
    def program(self,effects,term=None,initial=()):
        k=Key(0x1000);return Program((RegDecl('a'),),initial,(),(),None,k,(Block(k,tuple(effects),term or Exit(Const(0,64))),))
    def test_partial_register_then_zero_extend(self):
        p=self.program((WriteReg('a',Const(0x34,8),'merge',8),ReadReg(Value(0,16),'a'),WriteReg('a',Const(7,32),'zero_extend'),ReadReg(Value(1,64),'a')),Exit(Value(1,64)),(('a',0x1234,mask(64)),))
        self.assertEqual(ir_eval(p).status,7)
        p=self.program((WriteReg('a',Const(0xab,8),'merge',8),ReadReg(Value(0,8),'a',8),Cast(Value(1,64),Value(0,8),'zext')),Exit(Value(1,64)),(('a',0x1234,mask(64)),))
        self.assertEqual(ir_eval(p).status,0xab)
        p=self.program((WriteReg('a',Const(7,32),'zero_extend'),ReadReg(Value(0,8),'a',32),Cast(Value(1,64),Value(0,8),'zext')),Exit(Value(1,64)),(('a',mask(64),mask(64)),))
        self.assertEqual(ir_eval(p).status,0)
    def test_undefined_state(self):
        p=self.program((WriteReg('a',Const(3,8),'merge'),ReadReg(Value(0,64),'a')),Exit(Value(0,64)))
        self.assertIn('undefined guest register',ir_eval(p).fault)
        p=self.program((WriteFlag('AF',None),ReadFlag(Value(0,'bool'),'AF')))
        self.assertIn('undefined architecture flag',ir_eval(p).fault)
    def test_bad_ssa(self):
        for effects in [(WriteReg('a',Value(1,64)),),(ReadReg(Value(0,64),'a'),ReadReg(Value(0,64),'a')),(WriteReg('a',Const(1,8),'replace'),)]:
            with self.assertRaises(InvalidIR):validate(self.program(effects))
    def test_explicit_c_flag_effects(self):
        gcc=shutil.which('gcc')
        if not gcc:self.skipTest('gcc required')
        for op,a,b,expected in [('add',127,1,(False,False,True,False,True,True)),('add',255,1,(True,True,True,True,False,False)),('sub',0,1,(True,True,True,False,True,False))]:
            with self.subTest(op=op,a=a,b=b):
                k=Key(1);fail=Key(100);success=Key(101)
                kinds=('carry' if op=='add' else 'borrow','parity','aux','zero','sign','overflow')
                outputs=tuple((name,Value(i+1,'bool')) for i,name in enumerate(kinds))
                effects=(Alu(Value(0,8),op,Const(a,8),Const(b,8),outputs),)+tuple(WriteFlag(flag,value) for flag,(_,value) in zip(FLAGS,outputs))
                blocks=[Block(k,effects,Goto(Key(2)))]
                for i,(name,want) in enumerate(zip(FLAGS,expected)):
                    check=Key(2+i);next_key=Key(3+i) if i<5 else success
                    blocks.append(Block(check,(ReadFlag(Value(0,'bool'),name),),Branch(Value(0,'bool'),next_key if want else fail,fail if want else next_key)))
                blocks.extend((Block(success,(),Exit(Const(42,64))),Block(fail,(),Exit(Const(99,64)))))
                p=Program((RegDecl('a'),),(),(),(),None,k,tuple(blocks))
                self.assertEqual(ir_eval(p).status,42)
                with tempfile.TemporaryDirectory() as td:
                    c=Path(td)/'typed.c';exe=Path(td)/'owned';c.write_text(emit_c(p))
                    x=subprocess.run([gcc,'-std=c11','-O2','-static',str(c),'-o',str(exe)],capture_output=True);self.assertEqual(x.returncode,0,x.stderr)
                    self.assertEqual(subprocess.run([str(exe)]).returncode,42)
class Fixtures(unittest.TestCase):
    def setUp(self):
        if platform.machine().lower() not in ('x86_64','amd64') or not shutil.which('as') or not shutil.which('ld'):self.skipTest('requires x86_64 binutils')
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.work=Path(self.tmp.name)
    def build(self,name):
        obj=self.work/(name+'.o');exe=self.work/name
        subprocess.run(['as','--64','-o',str(obj),str(FIXTURES/(name+'.S'))],check=True)
        subprocess.run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(exe),str(obj)],check=True)
        return exe
    def test_reference_positive_matrix(self):
        for name,expected in POSITIVE:
            with self.subTest(name=name):
                exe=self.build(name);native=subprocess.run([str(exe)],capture_output=True,timeout=10)
                p=lift_x86_image(load_elf(exe));r=ir_eval(p)
                self.assertIsNone(r.fault);self.assertEqual((r.status,r.stdout),expected)
                self.assertEqual((r.status,r.stdout,r.stderr),(native.returncode,native.stdout,native.stderr))
    def test_static_rejections(self):
        for name,reason in [('unsupported','unsupported'),('recursive','static call depth'),('entry_ret','approved continuation'),('undefined_test','undefined guest register')]:
            with self.subTest(name=name),self.assertRaisesRegex(Unsupported,reason):lift_x86_image(load_elf(self.build(name)))
    def test_runtime_rejections(self):
        for name,reason in [('memory_ro','guest memory fault'),('stack_uninitialized','undefined synthetic stack read'),('stack_underflow','synthetic stack bounds fault'),('return_mismatch','return continuation mismatch')]:
            with self.subTest(name=name):
                r=ir_eval(lift_x86_image(load_elf(self.build(name))));self.assertEqual(r.status,125);self.assertIn(reason,r.fault)
if __name__=='__main__':unittest.main()
