"""Exact legacy SSE2 scalar/byte shuffle semantics around owned memset blocker."""
import importlib.util
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest
from chimera.elf import Segment,PF_R,PF_W
from chimera.memory import GuestMemory
from chimera.vector128 import (V128,VectorInstruction,UnsupportedVector,decode_sse2_text,
    decode_program,execute_slice,movd_from_gpr,unpack_low_bytes,shuffle_low_words,shuffle_dwords)
from chimera.vector_c import emit_vector_c
from chimera.__main__ import verify_target

FIXTURES=Path(__file__).parent/'fixtures'

class TestLibcVectorForms(unittest.TestCase):
    def test_movd_low32_zero_high96(self):
        op=decode_sse2_text('movd','xmm0, ecx')
        self.assertEqual((op.scalar,op.width),('rcx',32))
        initial={'xmm0':V128(bytes([255])*16)}
        memory=GuestMemory([])
        got=execute_slice((op,),initial,{'rcx':0xDEADBEEF12345678},memory)
        self.assertEqual(got['xmm0'].data,bytes.fromhex('78563412')+bytes(12))
        self.assertEqual(initial['xmm0'].data,bytes([255])*16)
        for value in (None,-1,1<<64,True):
            with self.subTest(value=value),self.assertRaises(UnsupportedVector):movd_from_gpr(value)
        with self.assertRaises(UnsupportedVector):execute_slice((op,),initial,{},memory)
    def test_unpack_distinct_and_self(self):
        a=V128(bytes(range(16)));b=V128(bytes(range(0xA0,0xB0)))
        expected=bytes([0,0xA0,1,0xA1,2,0xA2,3,0xA3,4,0xA4,5,0xA5,6,0xA6,7,0xA7])
        self.assertEqual(unpack_low_bytes(a,b).data,expected)
        op=decode_sse2_text('punpcklbw','xmm0, xmm1')
        self.assertEqual(execute_slice((op,),{'xmm0':a,'xmm1':b},{},GuestMemory([]))['xmm0'].data,expected)
        self.assertEqual(unpack_low_bytes(a,a).data,bytes(v for v in range(8) for _ in range(2)))
        with self.assertRaises(UnsupportedVector):execute_slice((op,),{'xmm0':a},{},GuestMemory([]))
    def test_all_shuffle_immediates_and_source_upper_lanes(self):
        # Byte-slice oracle independent of lane-conversion implementation.
        source=bytes((17*i+3)&255 for i in range(16))
        vec=V128(source);old=V128(bytes([255])*16)
        for imm in range(256):
            with self.subTest(imm=imm):
                words=[source[j:j+2] for j in range(0,8,2)]
                low=b''.join(words[(imm//(4**i))%4] for i in range(4))+source[8:]
                chunks=[source[j:j+4] for j in range(0,16,4)]
                full=b''.join(chunks[(imm//(4**i))%4] for i in range(4))
                self.assertEqual(shuffle_low_words(vec,imm).data,low)
                self.assertEqual(shuffle_dwords(vec,imm).data,full)
                op=decode_sse2_text('pshuflw',f'xmm0, xmm1, {imm:#x}')
                got=execute_slice((op,),{'xmm0':old,'xmm1':vec},{},GuestMemory([]))
                self.assertEqual(got['xmm0'].data,low)
                self.assertEqual(got['xmm0'].data[8:],source[8:])
                op=decode_sse2_text('pshufd',f'xmm0, xmm1, {imm}')
                self.assertEqual(execute_slice((op,),{'xmm0':old,'xmm1':vec},{},GuestMemory([]))['xmm0'].data,full)
    def test_fail_closed_legacy_forms(self):
        for mnemonic,text in [('movd','xmm0, rcx'),('movd','xmm0, dword ptr [rcx]'),
                              ('movd','mm0, ecx'),('vmovd','xmm0, ecx'),('punpcklbw','xmm0, xmmword ptr [rax]'),
                              ('vpunpcklbw','xmm0, xmm0, xmm1'),('pshuflw','xmm0, xmm1, 0x100'),('pshufd','xmm0, xmm1, -1'),
                              ('pshufd','xmm0, xmm1, 0x44, xmm2'),('pshufd','xmm0, xmmword ptr [rax], 0x44')]:
            with self.subTest(mnemonic=mnemonic,text=text),self.assertRaises(UnsupportedVector):
                decode_sse2_text(mnemonic,text)
        with self.assertRaises(UnsupportedVector):VectorInstruction('shufd','xmm0','xmm1',width=16,imm=0)
        with self.assertRaises(UnsupportedVector):shuffle_dwords(V128(bytes(16)),True)
        # The earlier fixed-two-buffer C backend deliberately does not admit scalar broadcasts.
        ops=(decode_sse2_text('movd','xmm0, ecx'),decode_sse2_text('movdqu','xmmword ptr [rdx], xmm0'))
        with self.assertRaises(UnsupportedVector):emit_vector_c(ops,'sse2')
    def test_mathematical_broadcast_identity(self):
        if importlib.util.find_spec('z3') is None:self.skipTest('Z3 unavailable; no universal proof claim')
        import z3
        x=z3.BitVec('broadcast_input',32)
        movd=z3.ZeroExt(96,x)
        # Exact symbolic PUNPCKLBW self, then PSHUFLW imm=0 preserves high64,
        # then PSHUFD imm=0x44 selects low two dwords twice.
        low_bytes=[z3.Extract(8*i+7,8*i,movd) for i in reversed(range(8))]
        unpacked=z3.Concat(*(v for v in low_bytes for _ in range(2)))
        lowword=z3.Extract(15,0,unpacked)
        shuflw=z3.Concat(z3.Extract(127,64,unpacked),lowword,lowword,lowword,lowword)
        imm=0x44
        dwords=[z3.Extract(32*((imm>>(2*i))&3)+31,32*((imm>>(2*i))&3),shuflw) for i in reversed(range(4))]
        actual=z3.Concat(*dwords);expected=z3.Concat(*([z3.Extract(7,0,x)]*16))
        solver=z3.Solver();solver.set(timeout=5000);solver.add(actual!=expected)
        self.assertEqual(solver.check(),z3.unsat,'broadcast identity not proven')

class TestOwnedNativeFill(unittest.TestCase):
    def test_compare_owned_sse2_all_byte_inputs(self):
        if platform.machine().lower() not in ('x86_64','amd64') or any(shutil.which(t) is None for t in ('gcc','as','objcopy')):
            self.skipTest('requires native x86-64 compiler and GNU binutils')
        if importlib.util.find_spec('capstone') is None:self.skipTest('Capstone unavailable')
        with tempfile.TemporaryDirectory() as td:
            work=Path(td);obj=work/'fill.o';raw=work/'fill.bin';exe=work/'fill'
            def checked(cmd):
                p=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=120)
                self.assertEqual(p.returncode,0,p.stderr.decode(errors='replace'));return p
            checked(['as','--64','-o',obj,FIXTURES/'libc_vector_fill.S'])
            checked(['objcopy','-O','binary','-j','.text',obj,raw])
            code=raw.read_bytes();self.assertEqual(code[-1],0xC3)
            ops=decode_program(code[:-1],'sse2')
            self.assertEqual(tuple(o.op for o in ops),('movd','unpacklo8','shuflw','shufd','store'))
            checked(['gcc','-std=c11','-O2','-static',FIXTURES/'libc_vector_fill_driver.c',obj,'-o',exe])
            verify_target(exe,'x86_64')
            native=checked([exe]).stdout
            self.assertEqual(len(native),256*16)
            for i in range(256):
                with self.subTest(byte=i):
                    scalar=((0x9e377900^(i*0x01010100))|i)&0xffffffff
                    mem=GuestMemory([Segment(0x1000,b'',16,PF_R|PF_W)])
                    execute_slice(ops,{}, {'rdi':scalar,'rsi':0x1000},mem)
                    expected=bytes([i])*16
                    self.assertEqual(mem.read(0x1000,16),expected)
                    self.assertEqual(native[i*16:(i+1)*16],expected)

if __name__=='__main__':unittest.main()
