import random,unittest
from chimera.ir import Reg,Imm,Instr,Program,validate,evaluate,evaluate_state,IRValidationError
from chimera.bitvector import add_flags,sub_flags
class BitvectorIRTests(unittest.TestCase):
    def program(self,op,width=64,unary=False):
        args=(Reg('a',width),) if unary else (Reg('a',width),Reg('b',width))
        return Program(('a','b','out'),('a','b'),(Instr('out',width,op,args),),Reg('out',64))
    def test_wrap_zero_extend(self):
        self.assertEqual(evaluate(self.program('add',32),[0xffffffffffffffff,2]),1)
        self.assertEqual(evaluate(self.program('sub',32),[0,1]),0xffffffff)
        self.assertEqual(evaluate(self.program('mul',64),[1<<63,2]),0)
    def test_logic_unary(self):
        for op,v in [('xor',0x55),('and',0xaa),('or',0xff)]:self.assertEqual(evaluate(self.program(op),[0xaa,0xff]),v)
        self.assertEqual(evaluate(self.program('not',32,True),[0,0]),0xffffffff)
        self.assertEqual(evaluate(self.program('neg',64,True),[1,0]),(1<<64)-1)
    def test_shift_mask(self):
        self.assertEqual(evaluate(self.program('shl',32),[3,33]),6)
        self.assertEqual(evaluate(self.program('shl',64),[7,64]),7)
        self.assertEqual(evaluate(self.program('ashr',32),[0x80000000,1]),0xc0000000)
        self.assertEqual(evaluate(self.program('ashr',64),[-1,63]),(1<<64)-1)
    def test_reject_malformed(self):
        for p in (Program(('a','r'),(),(Instr('r',64,'mov',(Reg('a'),)),),Reg('r')),
                  Program(('a','r'),('a',),(Instr('r',64,'add',(Reg('a',32),Imm(1))),),Reg('r')),
                  Program(('a',),('a',),(Instr('a',16,'mov',(Imm(1,16),)),),Reg('a')),
                  Program(('a',),('a',),(Instr('a',64,'load',(Reg('a'),)),),Reg('a'))):
            with self.assertRaises(IRValidationError):validate(p)
    def test_flag_oracle(self):
        def signed(v,w):
            v&=(1<<w)-1
            return v-(1<<w) if v&(1<<(w-1)) else v
        rng=random.Random(42)
        for w in (8,16,32,64):
            m=(1<<w)-1
            pairs=((a,b) for a in range(256) for b in range(256)) if w==8 else ((rng.getrandbits(w),rng.getrandbits(w)) for _ in range(2000))
            for a,b in pairs:
                for sub,f in ((False,add_flags),(True,sub_flags)):
                    r=(a-b if sub else a+b)&m
                    s=signed(a,w)-signed(b,w) if sub else signed(a,w)+signed(b,w)
                    self.assertEqual(f(a,b,w),(r,int(r==0),int(signed(r,w)<0),int(a<b if sub else a+b>m),int(not -(1<<(w-1))<=s<(1<<(w-1)))))
if __name__=='__main__':unittest.main()
