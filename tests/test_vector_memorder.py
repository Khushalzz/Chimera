"""Owned vector-slice, mathematical lane and SC litmus regressions."""
import importlib.util
import math
import random
import struct
import unittest
from chimera.elf import Segment,PF_R,PF_W
from chimera.memory import GuestMemory,MemoryFault
from chimera.vector128 import V128,LANES,BITWISE,UnsupportedVector,VectorInstruction,binary,decode_sse2_text,decode_neon_text,decode_program,execute_slice
from chimera.verify.vector128 import prove_binary
from chimera.memorder import Load,Store,Fence,fence_marker,sc_traces

# Benign vector checksum/XOR slices. Exact normal base-only load, lane add,
# bitwise XOR, store. Bytes are fixtures for decoding, never host-executed.
# x86:
#   movdqu (%rdi), %xmm0; movdqu (%rsi), %xmm1
#   paddb %xmm1, %xmm0; pxor %xmm1, %xmm0; movdqu %xmm0, (%rdx)
SSE_BYTES=bytes.fromhex('f3 0f 6f 07 f3 0f 6f 0e 66 0f fc c1 66 0f ef c1 f3 0f 7f 02')
# AArch64:
#   ldr q0, [x0]; ldr q1, [x1]; add v0.16b, v0.16b, v1.16b
#   eor v0.16b, v0.16b, v1.16b; str q0,[x2]
NEON_BYTES=struct.pack('<5I',0x3DC00000,0x3DC00021,0x4E218400,0x6E211C00,0x3D800040)

class TestLaneSemantics(unittest.TestCase):
    def test_lane_overflow_wrap_no_cross_lane_carry(self):
        for width in LANES:
            with self.subTest(width=width):
                n=128//width;m=(1<<width)-1
                a=V128.from_lanes(width,[m]+[0]*(n-1))
                b=V128.from_lanes(width,[1]+[0]*(n-1))
                self.assertEqual(binary('add',a,b,width).lanes(width),(0,)*n)
                zero=V128(bytes(16))
                self.assertEqual(binary('sub',zero,b,width).lanes(width),(m,)+(0,)*(n-1))
    def test_concrete_differential(self):
        rng=random.Random(341)
        for width in LANES:
            m=(1<<width)-1;n=128//width
            for _ in range(250):
                a=[rng.getrandbits(width) for _ in range(n)];b=[rng.getrandbits(width) for _ in range(n)]
                x,y=V128.from_lanes(width,a),V128.from_lanes(width,b)
                expected={'add':[(i+j)&m for i,j in zip(a,b)],'sub':[(i-j)&m for i,j in zip(a,b)],'and':[i&j for i,j in zip(a,b)],'or':[i|j for i,j in zip(a,b)],'xor':[i^j for i,j in zip(a,b)]}
                for op,values in expected.items():self.assertEqual(binary(op,x,y,width).lanes(width),tuple(values))
    def test_invalid_type_and_length(self):
        for data in (b'',bytes(15),bytes(17),bytearray(16)):
            with self.subTest(data=data),self.assertRaises(UnsupportedVector):V128(data)
        for width,lanes in [(1,[0]*128),(8,[0]*15),(8,[0]*17),(8,[256]*16),(8,[True]*16)]:
            with self.subTest(width=width,lanes=lanes),self.assertRaises(UnsupportedVector):V128.from_lanes(width,lanes)
        with self.assertRaises(UnsupportedVector):binary('mul',V128(bytes(16)),V128(bytes(16)),8)
    def test_text_mapping_rejects_unsupported(self):
        for mnemonic,ops in [('paddb','xmm0, xmm1'),('paddw','xmm0, xmm1'),('paddd','xmm0, xmm1'),('paddq','xmm0, xmm1')]:
            self.assertEqual(decode_sse2_text(mnemonic,ops).op,'add')
        for arrangement,width in [('16b',8),('8h',16),('4s',32),('2d',64)]:
            self.assertEqual(decode_neon_text('add',f'v0.{arrangement}, v1.{arrangement}, v2.{arrangement}').width,width)
        for mnemonic,ops in [('paddsb','xmm0, xmm1'),('pxor','xmm0, xmmword ptr [rax]'),('movdqu','xmm0, xmmword ptr [rax + 8]'),('movdqu','xmm0, xmmword ptr fs:[rax]'),('vpxor','xmm0, xmm1, xmm2')]:
            with self.subTest(mnemonic=mnemonic,ops=ops),self.assertRaises(UnsupportedVector):decode_sse2_text(mnemonic,ops)
        for mnemonic,ops in [('sqadd','v0.16b, v1.16b, v2.16b'),('add','v0.8b, v1.8b, v2.8b'),('add','v0.16b, v1.8h, v2.16b'),('ldr','q0, [x0, #16]'),('str','q0, [x0], #16')]:
            with self.subTest(mnemonic=mnemonic,ops=ops),self.assertRaises(UnsupportedVector):decode_neon_text(mnemonic,ops)
        with self.assertRaises(UnsupportedVector):VectorInstruction('add','xmm0','v1','xmm2',8)

class TestVectorMemory(unittest.TestCase):
    def run_checksum(self,ops,gprs):
        left=bytes([255,1,250,3,240,5,230,7,220,9,210,11,200,13,190,15])
        right=bytes(range(1,17))
        mem=GuestMemory([Segment(0x1000,left,16,PF_R),Segment(0x2000,right,16,PF_R),Segment(0x3000,b'',16,PF_R|PF_W)])
        expected=bytes(((a+b)&255)^b for a,b in zip(left,right))
        execute_slice(ops,{},gprs,mem)
        self.assertEqual(mem.read(0x3000,16),expected)
    def test_text_adapters_checksum(self):
        sse=tuple(decode_sse2_text(m,a) for m,a in [('movdqu','xmm0, xmmword ptr [rdi]'),('movdqu','xmm1, xmmword ptr [rsi]'),('paddb','xmm0, xmm1'),('pxor','xmm0, xmm1'),('movdqu','xmmword ptr [rdx], xmm0')])
        neon=tuple(decode_neon_text(m,a) for m,a in [('ldr','q0, [x0]'),('ldr','q1, [x1]'),('add','v0.16b, v0.16b, v1.16b'),('eor','v0.16b, v0.16b, v1.16b'),('str','q0, [x2]')])
        self.run_checksum(sse,{'rdi':0x1000,'rsi':0x2000,'rdx':0x3000})
        self.run_checksum(neon,{'x0':0x1000,'x1':0x2000,'x2':0x3000})
    def test_raw_owned_decoding(self):
        if importlib.util.find_spec('capstone') is None:self.skipTest('Capstone unavailable')
        self.run_checksum(decode_program(SSE_BYTES,'sse2'),{'rdi':0x1000,'rsi':0x2000,'rdx':0x3000})
        self.run_checksum(decode_program(NEON_BYTES,'neon'),{'x0':0x1000,'x1':0x2000,'x2':0x3000})
        with self.assertRaises(UnsupportedVector):decode_program(SSE_BYTES+b'\x90','sse2')
        with self.assertRaises(UnsupportedVector):decode_program(NEON_BYTES+b'\x00','neon')
    def test_alignment_permissions_and_range(self):
        mem=GuestMemory([Segment(0x1000,bytes(range(32)),32,PF_R|PF_W),Segment(0x2000,bytes(16),16,PF_R)])
        aligned=decode_sse2_text('movdqa','xmm0, xmmword ptr [rax]')
        unaligned=decode_sse2_text('movdqu','xmm0, xmmword ptr [rax]')
        self.assertEqual(execute_slice((aligned,),{}, {'rax':0x1000},mem)['xmm0'].data,bytes(range(16)))
        self.assertEqual(execute_slice((unaligned,),{}, {'rax':0x1001},mem)['xmm0'].data,bytes(range(1,17)))
        with self.assertRaisesRegex(UnsupportedVector,'alignment'):execute_slice((aligned,),{}, {'rax':0x1001},mem)
        with self.assertRaises(MemoryFault):execute_slice((unaligned,),{}, {'rax':0x1011},mem)
        with self.assertRaises(UnsupportedVector):execute_slice((unaligned,),{}, {'rax':(1<<64)-15},mem)
        store=decode_sse2_text('movdqu','xmmword ptr [rax], xmm0')
        regs={'xmm0':V128(bytes([9])*16)}
        with self.assertRaises(MemoryFault):execute_slice((store,),regs,{'rax':0x2000},mem)
        self.assertEqual(mem.read(0x2000,16),bytes(16))
        with self.assertRaises(MemoryFault):execute_slice((store,),regs,{'rax':0x1011},mem)
        self.assertEqual(mem.read(0x1000,32),bytes(range(32)))
        with self.assertRaises(UnsupportedVector):execute_slice((store,),{}, {'rax':0x1000},mem)

class TestVectorProof(unittest.TestCase):
    def test_invalid_proof(self):
        self.assertEqual(prove_binary('mul',8).status,'UNSUPPORTED')
        self.assertEqual(prove_binary('add',128).status,'UNSUPPORTED')
    def test_universal_lane_formulas(self):
        if importlib.util.find_spec('z3') is None:self.skipTest('Z3 unavailable; no proof claim')
        for op in ('add','sub',*BITWISE):
            widths=LANES if op in ('add','sub') else (*LANES,128)
            for width in widths:
                with self.subTest(op=op,width=width):
                    proof=prove_binary(op,width)
                    self.assertEqual(proof.status,'PROVEN_EQUIVALENT',proof.reason)
                    self.assertIsNone(proof.counterexample)

class TestSCModel(unittest.TestCase):
    def test_store_buffering_fences_preserved(self):
        threads=((Store('x',1),fence_marker('x86_64','mfence'),Load('y','r')),(Store('y',1),fence_marker('aarch64','dmb','ish'),Load('x','r')))
        traces=sc_traces(threads,{'x':0,'y':0})
        self.assertEqual(len(traces),math.comb(6,3))
        outcomes={(dict(t.reads[0])['r'],dict(t.reads[1])['r']) for t in traces}
        self.assertEqual(outcomes,{(0,1),(1,0),(1,1)})
        for t in traces:
            for tid,marker in [(0,'fence:x86-mfence'),(1,'fence:arm-dmb-ish')]:
                events=[(pc,kind) for i,pc,kind in t.events if i==tid]
                self.assertEqual(events,[(0,'store'),(1,marker),(2,'load')])
    def test_message_passing(self):
        threads=((Store('data',1),Fence('release'),Store('ready',1)),(Load('ready','r'),Fence('acquire'),Load('data','d')))
        traces=sc_traces(threads,{'data':0,'ready':0})
        pairs={(dict(t.reads[1])['r'],dict(t.reads[1])['d']) for t in traces}
        self.assertEqual(pairs,{(0,0),(0,1),(1,1)})
    def test_load_buffering_no_cyclic_future_values(self):
        threads=((Load('y','r'),Store('x',1)),(Load('x','r'),Store('y',1)))
        traces=sc_traces(threads,{'x':0,'y':0})
        self.assertEqual({(dict(t.reads[0])['r'],dict(t.reads[1])['r']) for t in traces},{(0,0),(0,1),(1,0)})
    def test_unsupported_atomic_or_budget(self):
        with self.assertRaises(ValueError):sc_traces(((('atomic-rmw','x'),),),{'x':0})
        with self.assertRaises(ValueError):sc_traces(((Fence('unknown'),),),{'x':0})
        with self.assertRaises(ValueError):fence_marker('aarch64','dmb','unknown')
        with self.assertRaises(RuntimeError):sc_traces(((Store('x',1),),(Load('x','r'),)),{'x':0},budget=1)

if __name__=='__main__':unittest.main()
