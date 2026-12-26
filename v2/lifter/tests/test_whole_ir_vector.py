"""Whole-guest v128 IR validation and reference execution."""
import unittest
from dataclasses import replace
from chimera.elf import Segment,PF_R,PF_W
from chimera.ir import schema as s
from chimera.ir.reference import ir_eval
from chimera.c_lowerer import emit_c
from chimera.dbt import admit,DBTUnsupported
from chimera.verify.smt import verify_equivalent

K=s.Key; C=s.Const; V=s.Value; VV=s.VValue; B=s.Block
OUT=0x3000

def make(blocks,*,regs=(),flags=(),segments=(),stack=None,vregs=(),vinit=()):
    return s.Program((s.RegDecl('rax'),),regs,flags,segments,stack,blocks[0].key,tuple(blocks),
                     tuple(s.VRegDecl(n) for n in vregs),vinit)

def write_exit(effects,*,addr=OUT,count=16,segments=None,stack=None,vregs=(),vinit=()):
    if segments is None:segments=(Segment(OUT,b'',count,PF_R|PF_W),)
    return make([B(K(1),tuple(effects),s.Syscall('write',(C(1,64),C(addr,64),C(count,64)),'rax',K(2))),
                 B(K(2),(),s.Exit(C(0,64)))],segments=segments,stack=stack,vregs=vregs,vinit=vinit)

class TestVectorIRReference(unittest.TestCase):
    def test_movd_low32_known_cross_block_fill_and_flags(self):
        # Upper scalar bits undefined; only a checked low-u32 read is consumed.
        # Scalar SSA ID 0 and vector SSA ID 0 are distinct namespaces.
        p=make([B(K(1),(s.ReadReg(V(0,32),'rax'),s.VMovD(VV(0),V(0,32)),s.VWriteReg('xmm0',VV(0))),s.Goto(K(2))),
                B(K(2),(s.VReadReg(VV(0),'xmm0'),s.VUnpackLo8(VV(1),VV(0),VV(0)),
                        s.VShuffleLo16(VV(2),VV(1),0),s.VShuffle32(VV(3),VV(2),0x44),
                        s.VWriteReg('xmm0',VV(3)),s.VReadReg(VV(4),'xmm0'),s.VStore(C(OUT,64),VV(4)),
                        s.ReadFlag(V(0,'bool'),'ZF')),s.Branch(V(0,'bool'),K(3),K(4))),
                B(K(3),(),s.Syscall('write',(C(1,64),C(OUT,64),C(16,64)),'rax',K(5))),
                B(K(4),(),s.Exit(C(99,64))),B(K(5),(),s.Exit(C(0,64)))],
               regs=(('rax',0xdeadbeef12345678,0xffffffff),),flags=(('ZF',True),),
               segments=(Segment(OUT,b'',16,PF_R|PF_W),),vregs=('xmm0',))
        s.validate(p);r=ir_eval(p)
        self.assertIsNone(r.fault);self.assertEqual((r.status,r.stdout),(0,b'\x78'*16))
        # The same MOVD from an undefined low bit must fault at the scalar read.
        bad=replace(p,initial_regs=(('rax',0x12345678,0xfffffffe),))
        self.assertIn('undefined guest register',ir_eval(bad).fault)
    def test_movd_exact_upper96_and_initial_vector_state(self):
        p=write_exit((s.VMovD(VV(0),C(0x12345678,32)),s.VStore(C(OUT,64),VV(0))))
        self.assertEqual(ir_eval(p).stdout,bytes.fromhex('78563412')+bytes(12))
        data=bytes(range(16))
        p=write_exit((s.VReadReg(VV(0),'xmm1'),s.VStore(C(OUT,64),VV(0))),vregs=('xmm1',),vinit=(('xmm1',data),))
        self.assertEqual(ir_eval(p).stdout,data)
    def test_unpack_low_bytes_distinct_sources(self):
        a=bytes(range(16));b=bytes(range(32,48))
        p=write_exit((s.VConst(VV(0),a),s.VConst(VV(1),b),s.VUnpackLo8(VV(2),VV(0),VV(1)),s.VStore(C(OUT,64),VV(2))))
        expected=bytes([0,32,1,33,2,34,3,35,4,36,5,37,6,38,7,39])
        self.assertEqual(ir_eval(p).stdout,expected)
    def test_all_shuffle_selectors_preserve_exact_source_lanes(self):
        data=bytes((13*i+7)&255 for i in range(16))
        words=[data[j:j+2] for j in range(0,8,2)]
        dwords=[data[j:j+4] for j in range(0,16,4)]
        for imm in range(256):
            p=write_exit((s.VConst(VV(0),data),s.VShuffleLo16(VV(1),VV(0),imm),s.VShuffle32(VV(2),VV(0),imm),
                          s.VStore(C(OUT,64),VV(1)),s.VStore(C(OUT+16,64),VV(2))),count=32)
            low=b''.join(words[(imm//(4**i))%4] for i in range(4))+data[8:]
            full=b''.join(dwords[(imm//(4**i))%4] for i in range(4))
            with self.subTest(imm=imm):
                r=ir_eval(p);self.assertIsNone(r.fault);self.assertEqual(r.stdout,low+full)
    def test_vector_undefined_and_explicit_undef(self):
        for initial in ((),(('xmm0',None),)):
            p=write_exit((s.VReadReg(VV(0),'xmm0'),s.VStore(C(OUT,64),VV(0))),vregs=('xmm0',),vinit=initial)
            r=ir_eval(p);self.assertEqual(r.status,125);self.assertIn('undefined guest vector register xmm0',r.fault)
        p=write_exit((s.VConst(VV(0),bytes(16)),s.VWriteReg('xmm0',VV(0)),s.VWriteReg('xmm0',None),
                      s.VReadReg(VV(1),'xmm0'),s.VStore(C(OUT,64),VV(1))),vregs=('xmm0',))
        self.assertIn('undefined guest vector register',ir_eval(p).fault)
    def test_unaligned_load_store_exact_bytes(self):
        src=bytes(range(32));dst=b'\xa5'*18
        segs=(Segment(0x1000,src,32,PF_R),Segment(OUT,dst,18,PF_R|PF_W))
        p=write_exit((s.VLoad(VV(0),C(0x1001,64)),s.VStore(C(OUT+1,64),VV(0))),count=18,segments=segs)
        r=ir_eval(p);self.assertIsNone(r.fault);self.assertEqual(r.stdout,b'\xa5'+src[1:17]+b'\xa5')
    def test_vector_memory_alignment_permissions_cross_region(self):
        cases=[
            ((s.VLoad(VV(0),C(0x1001,64),16),),(Segment(0x1000,bytes(32),32,PF_R),),'alignment fault'),
            ((s.VConst(VV(0),bytes(16)),s.VStore(C(0x1001,64),VV(0),16)),(Segment(0x1000,bytes(32),32,PF_R|PF_W),),'alignment fault'),
            ((s.VLoad(VV(0),C(0x1001,64)),),(Segment(0x1000,bytes(16),16,PF_R),),'guest memory fault'),
            ((s.VConst(VV(0),bytes(16)),s.VStore(C(0x1000,64),VV(0))), (Segment(0x1000,bytes(16),16,PF_R),),'guest memory fault'),
            ((s.VLoad(VV(0),C((1<<64)-15,64)),),(),'guest memory fault'),
        ]
        for effects,segs,reason in cases:
            p=make([B(K(1),effects,s.Exit(C(0,64)))],segments=segs)
            with self.subTest(effects=effects):
                r=ir_eval(p);self.assertEqual(r.status,125);self.assertIn(reason,r.fault)
    def test_stack_definedness_whole_vector(self):
        stack=s.Stack(0x1000,64,initial=b'\xff'*8)
        addr=stack.top-16
        p=make([B(K(1),(s.VLoad(VV(0),C(addr,64)),),s.Exit(C(0,64)))],stack=stack)
        r=ir_eval(p);self.assertEqual(r.status,125);self.assertIn('undefined synthetic stack read',r.fault)
        data=bytes(range(16))
        p=write_exit((s.VConst(VV(0),data),s.VStore(C(addr,64),VV(0)),s.VLoad(VV(1),C(addr,64)),s.VStore(C(OUT,64),VV(1))),stack=stack)
        self.assertEqual(ir_eval(p).stdout,data)

class TestVectorIRValidation(unittest.TestCase):
    def test_invalid_vector_effects(self):
        good=s.VConst(VV(0),bytes(16))
        malformed=[
            (s.VReadReg(VV(0),'undeclared'),),(good,good),(s.VConst(VV(0),bytes(15)),),
            (s.VConst(VV(0),bytearray(16)),),(s.VMovD(VV(0),C(0,64)),),
            (good,s.VShuffleLo16(VV(1),VV(0),256)),(good,s.VShuffle32(VV(1),VV(0),True)),
            (s.VLoad(VV(0),C(0,32)),),(s.VLoad(VV(0),C(0,64),True),),
            (good,s.VStore(C(0,64),VV(0),8)),(s.VStore(C(0,64),V(0,64)),),
            (good,s.WriteReg('rax',VV(0))), (s.VWriteReg('xmm0',V(0,64)),),
            (s.VConst(V(0,64),bytes(16)),),(s.ReadReg(VV(0),'rax'),),
        ]
        for effects in malformed:
            with self.subTest(effects=effects),self.assertRaises(s.InvalidIR):
                s.validate(make([B(K(1),effects,s.Exit(C(0,64)))],vregs=('xmm0',)))
    def test_vector_ssa_does_not_cross_blocks(self):
        p=make([B(K(1),(s.VConst(VV(0),bytes(16)),),s.Goto(K(2))),
                B(K(2),(s.VWriteReg('xmm0',VV(0)),),s.Exit(C(0,64)))],vregs=('xmm0',))
        with self.assertRaises(s.InvalidIR):s.validate(p)
    def test_bad_vector_declarations(self):
        block=B(K(1),(),s.Exit(C(0,64)))
        for names,initial in [(('xmm0','xmm0'),()),(('rax',),()),(('xmm0',),(('xmm0',bytes(15)),)),
                              (('xmm0',),(('missing',bytes(16)),)),(('xmm0',),(('xmm0',None),('xmm0',None)))]:
            with self.subTest(names=names,initial=initial),self.assertRaises(s.InvalidIR):
                s.validate(make([block],vregs=names,vinit=initial))
    def test_backends_and_scalar_verifier_fail_closed(self):
        p=make([B(K(1),(s.VConst(VV(0),bytes(16)),),s.Goto(K(2))),B(K(2),(),s.Exit(C(0,64)))])
        s.validate(p)
        self.assertIn('ir_v128',emit_c(p))
        with self.assertRaisesRegex(s.InvalidIR,'freestanding C lowering unsupported'):emit_c(p,freestanding=True)
        with self.assertRaisesRegex(DBTUnsupported,'explicit opt-in'):admit(p)
        result=verify_equivalent(p.registers,p.blocks[0],p.blocks[0])
        self.assertEqual(result.status,'UNSUPPORTED')
        # Declared architectural vector state is explicitly represented by AOT.
        # DBT remains disabled unless explicitly enabled.
        declared=make([B(K(1),(),s.Exit(C(0,64)))],vregs=('xmm0',))
        self.assertIn('vr_xmm0',emit_c(declared))
        with self.assertRaisesRegex(DBTUnsupported,'explicit opt-in'):admit(declared)

if __name__=='__main__':unittest.main()
