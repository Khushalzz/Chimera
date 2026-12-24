"""Native C differential checks for explicit trusted whole-guest v128 IR."""
from dataclasses import replace
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest
from chimera.elf import Segment,PF_R,PF_W,PF_X
from chimera.ir import schema as s
from chimera.ir.reference import ir_eval
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for,verify_target

K=s.Key; C=s.Const; V=s.Value; VV=s.VValue; B=s.Block
OUT=0x3000
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())

def make(blocks,*,regs=(),flags=(),segments=(),stack=None,vregs=(),vinit=()):
    return s.Program((s.RegDecl('rax'),),regs,flags,segments,stack,blocks[0].key,tuple(blocks),
                     tuple(s.VRegDecl(n) for n in vregs),vinit)

def simple(effects,*,regs=(),segments=(),stack=None,vregs=(),vinit=()):
    return make([B(K(1),tuple(effects),s.Exit(C(0,64)))],regs=regs,segments=segments,stack=stack,vregs=vregs,vinit=vinit)

def output_block(key,addr,size,next_key):
    return B(K(key),(),s.Syscall('write',(C(1,64),C(addr,64),C(size,64)),'rax',K(next_key)))

def mixed_fixture():
    # One explicit owned program exercises every vector effect, register state
    # across blocks, low32-only known GPR, scalar flag and exact byte stores.
    data=bytes(range(0xA0,0xB0));input_bytes=bytes(range(32))
    stack=s.Stack(0x1000,64,initial=b'\xee'*8);stack_addr=stack.top-16
    p=make([
      B(K(1),(s.ReadReg(V(0,32),'rax'),s.VMovD(VV(0),V(0,32)),
              s.VWriteReg('xmm0',VV(0)),s.VStore(C(OUT+1,64),VV(0))),s.Goto(K(2))),
      B(K(2),(s.VReadReg(VV(0),'xmm0'),s.VReadReg(VV(1),'xmm1'),
              s.VUnpackLo8(VV(2),VV(0),VV(0)),s.VShuffleLo16(VV(3),VV(2),0),
              s.VShuffle32(VV(4),VV(3),0x44),s.VWriteReg('xmm0',VV(4)),
              s.VReadReg(VV(5),'xmm0'),s.VStore(C(OUT+17,64),VV(5)),
              s.VUnpackLo8(VV(6),VV(0),VV(1)),s.VStore(C(OUT+33,64),VV(6)),
              s.VLoad(VV(7),C(0x2001,64)),s.VStore(C(OUT+49,64),VV(7)),
              s.VConst(VV(8),data),s.VStore(C(stack_addr,64),VV(8),16),
              s.VLoad(VV(9),C(stack_addr,64),16),s.VStore(C(OUT+65,64),VV(9)),
              s.VWriteReg('xmm1',None),s.VWriteReg('xmm1',VV(9)),s.VReadReg(VV(10),'xmm1'),
              s.VShuffleLo16(VV(11),VV(10),0x1b),s.VStore(C(OUT+81,64),VV(11)),
              s.ReadFlag(V(0,'bool'),'ZF')),s.Branch(V(0,'bool'),K(3),K(4))),
      output_block(3,OUT,98,5),B(K(4),(),s.Exit(C(99,64))),B(K(5),(),s.Exit(C(0,64)))],
      regs=(('rax',0xdeadbeef12345678,0xffffffff),),flags=(('ZF',True),),
      segments=(Segment(0x2000,input_bytes,32,PF_R),Segment(OUT,b'\xa5'*98,98,PF_R|PF_W)),
      stack=stack,vregs=('xmm0','xmm1'),vinit=(('xmm1',data),))
    movd=bytes.fromhex('78563412')+bytes(12)
    unpack=bytes(x for i in range(8) for x in (movd[i],data[i]))
    low_reverse=b''.join(data[i:i+2] for i in (6,4,2,0))+data[8:]
    expected=b'\xa5'+movd+b'\x78'*16+unpack+input_bytes[1:17]+data+low_reverse+b'\xa5'
    return p,expected

def all_shuffles():
    # Compile once per target, but compare every selector and all output bytes.
    data=bytes((19*i+7)&255 for i in range(16));blocks=[];expected=bytearray()
    for start in range(0,256,32):
        effects=[]
        for imm in range(start,start+32):
            i=3*(imm-start)
            effects.extend((s.VConst(VV(i),data),s.VShuffleLo16(VV(i+1),VV(i),imm),
                            s.VShuffle32(VV(i+2),VV(i),imm),
                            s.VStore(C(OUT+32*imm,64),VV(i+1)),
                            s.VStore(C(OUT+32*imm+16,64),VV(i+2))))
            words=[data[j:j+2] for j in range(0,8,2)];dwords=[data[j:j+4] for j in range(0,16,4)]
            expected.extend(b''.join(words[(imm//(4**k))%4] for k in range(4))+data[8:])
            expected.extend(b''.join(dwords[(imm//(4**k))%4] for k in range(4)))
        n=start//32+1;blocks.append(B(K(n),tuple(effects),s.Goto(K(n+1))))
    blocks.extend((output_block(9,OUT,8192,10),B(K(10),(),s.Exit(C(0,64)))))
    return make(blocks,segments=(Segment(OUT,b'',8192,PF_R|PF_W),)),bytes(expected)

def faults():
    data=bytes(range(16));vc=s.VConst(VV(0),data)
    return (
        ('undefined-vector',simple((s.VReadReg(VV(0),'xmm0'),),vregs=('xmm0',))),
        ('explicit-undef',simple((vc,s.VWriteReg('xmm0',VV(0)),s.VWriteReg('xmm0',None),s.VReadReg(VV(1),'xmm0')),vregs=('xmm0',))),
        ('undefined-scalar-low32',simple((s.ReadReg(V(0,32),'rax'),s.VMovD(VV(0),V(0,32))),regs=(('rax',7,0xfffffffe),))),
        ('aligned-load-fault',simple((s.VLoad(VV(0),C(0x1001,64),16),),segments=(Segment(0x1000,bytes(32),32,PF_R),))),
        ('aligned-store-fault',simple((vc,s.VStore(C(0x1001,64),VV(0),16)),segments=(Segment(0x1000,bytes(32),32,PF_R|PF_W),))),
        ('cross-region',simple((s.VLoad(VV(0),C(0x1001,64)),),segments=(Segment(0x1000,bytes(16),16,PF_R),))),
        ('write-permission',simple((vc,s.VStore(C(0x1000,64),VV(0))),segments=(Segment(0x1000,bytes(16),16,PF_R),))),
        ('read-execute-only',simple((s.VLoad(VV(0),C(0x1000,64)),),segments=(Segment(0x1000,bytes(16),16,PF_X),))),
        ('stack-undefined',simple((s.VLoad(VV(0),C(0x1030,64)),),stack=s.Stack(0x1000,64,initial=b'\xee'*8))),
        ('address-overflow',simple((s.VLoad(VV(0),C((1<<64)-15,64)),))),
    )

class TestVectorCSource(unittest.TestCase):
    def test_scalar_source_not_vector_mode(self):
        p=simple((s.ReadReg(V(0,64),'rax'),))
        text=emit_c(p)
        self.assertNotIn('ir_v128',text);self.assertNotIn('vr_',text)
        self.assertIn('ir_undefined();',text)
    def test_freestanding_vector_explicit_reject(self):
        p=simple((s.VConst(VV(0),bytes(16)),))
        with self.assertRaisesRegex(s.InvalidIR,'freestanding C lowering unsupported'):
            emit_c(p,freestanding=True)

class TestVectorCExecution(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.work=Path(self.temp.name)
        self.env=os.environ.copy();self.env.setdefault('ZIG_LOCAL_CACHE_DIR',str(self.work/'zig-local'));self.env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(self.work/'zig-global'))
    def setup_target(self,target):
        emu=None if target==HOST else (shutil.which('qemu-'+target) or shutil.which('qemu-'+target+'-static'))
        if target!=HOST and not emu:self.skipTest('target QEMU-user unavailable')
        try:cc=compiler_for(target)
        except RuntimeError as exc:self.skipTest(str(exc))
        return cc,emu
    def check_program(self,target,cc,emu,name,p):
        src=self.work/(name+'.c');exe=self.work/name
        src.write_text(emit_c(p),encoding='utf-8')
        compile_result=subprocess.run([*cc,'-std=c11','-O2','-static',str(src),'-o',str(exe)],capture_output=True,env=self.env,timeout=180)
        self.assertEqual(compile_result.returncode,0,compile_result.stderr.decode(errors='replace'))
        verify_target(exe,target)
        actual=subprocess.run(([emu] if emu else [])+[str(exe)],capture_output=True,timeout=20)
        expected=ir_eval(p)
        self.assertEqual((actual.returncode,actual.stdout,actual.stderr),(expected.status,expected.stdout,expected.stderr))
        return expected
    def check_positive(self,target):
        cc,emu=self.setup_target(target)
        for name,builder in [('mixed',mixed_fixture),('all-shuffles',all_shuffles)]:
            p,expected=builder()
            with self.subTest(fixture=name,target=target):
                r=self.check_program(target,cc,emu,name,p)
                self.assertIsNone(r.fault);self.assertEqual((r.status,r.stdout),(0,expected))
    def check_faults(self,target):
        cc,emu=self.setup_target(target)
        for name,p in faults():
            with self.subTest(fixture=name,target=target):
                r=self.check_program(target,cc,emu,name,p)
                self.assertEqual(r.status,125);self.assertIsNotNone(r.fault)
    def test_x86_positive(self):self.check_positive('x86_64')
    def test_aarch64_positive(self):self.check_positive('aarch64')
    def test_x86_faults(self):self.check_faults('x86_64')
    def test_aarch64_faults(self):self.check_faults('aarch64')

if __name__=='__main__':unittest.main()
