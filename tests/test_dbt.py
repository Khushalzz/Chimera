"""Owned synthetic IR fixtures for lazy DBT and differential checks."""
from dataclasses import replace
import unittest
from unittest.mock import patch
from chimera import dbt
from chimera.elf import Segment,PF_R
from chimera.ir import schema as s
from chimera.ir.reference import ir_eval

K0,K1,K2=s.Key(0x1000),s.Key(0x1004),s.Key(0x1008)
MASK=s.mask(64)
C=lambda x:s.Const(x,64)
V=lambda i:s.Value(i,64)
BOOL=lambda i:s.Value(i,'bool')

def program(blocks,initial=(),segments=()):
    return s.Program((s.RegDecl('n'),s.RegDecl('total')),tuple(initial),(),tuple(segments),None,K0,tuple(blocks))

def loop():
    return program((
        s.Block(K0,(s.WriteReg('n',C(5)),s.WriteReg('total',C(0))),s.Goto(K1)),
        s.Block(K1,(s.ReadReg(V(0),'n'),s.ReadReg(V(1),'total'),
             s.Alu(V(2),'add',V(1),V(0)),s.WriteReg('total',V(2)),
             s.Alu(V(3),'sub',V(0),C(1),(('zero',BOOL(4)),)),
             s.WriteReg('n',V(3)),s.WriteFlag('ZF',BOOL(4)),s.ReadFlag(BOOL(5),'ZF')),
             s.Branch(BOOL(5),K2,K1)),
        s.Block(K2,(s.ReadReg(V(0),'total'),),s.Exit(V(0))),
    ))

def writing(addr=0x2000,fd=1,count=4):
    return program((
        s.Block(K0,(),s.Syscall('write',(C(fd),C(addr),C(count)),'n',K1)),
        s.Block(K1,(s.ReadReg(V(0),'n'),),s.Exit(V(0))),
    ),segments=(Segment(0x2000,b'ABC\n',4,PF_R),))

class AdmissionTests(unittest.TestCase):
    def test_reject_memory_effect_before_compile(self):
        p=program((s.Block(K0,(s.Load(V(0),C(0x2000)),),s.Exit(V(0))),))
        with patch('chimera.dbt._compile',side_effect=AssertionError('must not compile')):
            with self.assertRaises(dbt.DBTUnsupported):dbt.execute(p)
    def test_bad_edge(self):
        p=program((s.Block(K0,(),s.Goto(K1)),))
        with self.assertRaises(ValueError):dbt.admit(p)

available,reason=dbt.backend_status()
@unittest.skipUnless(available,reason)
class RuntimeTests(unittest.TestCase):
    def differential(self,p):
        a=dbt.execute(p);b=ir_eval(p)
        self.assertEqual((a.status,a.stdout,a.stderr),(b.status,b.stdout,b.stderr))
        self.assertEqual(a.fault,b.fault)
        return a
    def test_loop_native_cache(self):
        result=self.differential(loop())
        self.assertEqual(result.status,15)
        self.assertEqual(result.compiled_blocks,3)
        self.assertEqual(dict(result.hot_counts)[K1.pc],5)
    def test_checked_write(self):
        result=self.differential(writing())
        self.assertEqual((result.stdout,result.status),(b'ABC\n',4))
        for p in (writing(addr=0x1fff),writing(addr=0x2002),writing(fd=9)):
            result=dbt.execute(p);self.assertEqual(result.status,125);self.assertIsNotNone(result.fault)
            self.assertEqual(result.stdout,b'')
        result=dbt.execute(writing(),output_limit=2)
        self.assertEqual(result.status,125);self.assertEqual(result.stdout,b'')
    def test_step_budget_and_bad_successor(self):
        p=program((s.Block(K0,(),s.Goto(K0)),))
        r=dbt.execute(p,max_steps=4)
        self.assertEqual((r.status,r.compiled_blocks),(125,1))
        self.assertIn('budget',r.fault)
        with patch('chimera.dbt._compile', return_value=lambda state:2):
            r=dbt.execute(loop())
        self.assertEqual(r.status,125);self.assertIn('unapproved',r.fault)
    def test_undefined_state(self):
        p=program((s.Block(K0,(s.ReadReg(V(0),'n'),),s.Exit(V(0))),))
        r=dbt.execute(p)
        self.assertEqual(r.status,125);self.assertIn('undefined',r.fault)
    def test_partial_register_and_cast(self):
        byte=s.Value(0,8);wide=V(1);full=V(2)
        p=program((s.Block(K0,(s.WriteReg('n',s.Const(0x12,8),'merge',8),
            s.ReadReg(byte,'n',8),s.Cast(wide,byte,'zext'),s.WriteReg('total',wide),
            s.ReadReg(full,'total')),s.Exit(full)),))
        self.assertEqual(self.differential(p).status,0x12)
    def test_arithmetic_flags(self):
        # Pack all generic ALU flags into exit status; compare independent reference.
        for op,a,c in [('add',0x7f,1),('add',0xff,1),('sub',0,1),('sub',0x80,1),('xor',0xff,0xff)]:
            names=('zero','sign','parity')+(('carry' if op=='add' else 'borrow','overflow','aux') if op in ('add','sub') else ())
            flags=tuple((name,BOOL(i+1)) for i,name in enumerate(names))
            effects=[s.Alu(s.Value(0,8),op,s.Const(a,8),s.Const(c,8),flags)]
            result=C(0)
            for j,(_,flag) in enumerate(flags):
                v=V(20+j*2);r=V(21+j*2)
                effects.extend((s.Select(v,flag,C(1<<j),C(0)),s.Alu(r,'or',result,v)));result=r
            p=program((s.Block(K0,tuple(effects),s.Exit(result)),))
            with self.subTest(op=op,a=a,c=c):self.differential(p)

if __name__=='__main__':unittest.main()
