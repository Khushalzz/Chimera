"""Differential native C lowering tests using independently assembled owned slices."""
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest
from chimera.__main__ import compiler_for,verify_target
from chimera.elf import Segment,PF_R,PF_W
from chimera.memory import GuestMemory
from chimera.vector128 import decode_program,decode_sse2_text,decode_neon_text,execute_slice,UnsupportedVector
from chimera.vector_c import emit_vector_c

FIXTURES=Path(__file__).parent/'fixtures'
DRIVER=FIXTURES/'vector_c_driver.c'
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())

def expected_bytes(ops,isa):
    gprs={'rdi':0x1000,'rsi':0x2000,'rdx':0x3000} if isa=='sse2' else {'x0':0x1000,'x1':0x2000,'x2':0x3000}
    result=bytearray()
    for k in range(64):
        a=bytes((k*17+i*31+255)&255 for i in range(16))
        b=bytes((k*29+i*13+1)&255 for i in range(16))
        mem=GuestMemory([Segment(0x1000,a,16,PF_R),Segment(0x2000,b,16,PF_R),Segment(0x3000,b'',16,PF_R|PF_W)])
        execute_slice(ops,{},gprs,mem)
        result.extend(mem.read(0x3000,16))
    return bytes(result)

def neon_checksum():
    return tuple(decode_neon_text(m,a) for m,a in [('ldr','q0, [x0]'),('ldr','q1, [x1]'),('add','v0.16b, v0.16b, v1.16b'),('eor','v0.16b, v0.16b, v1.16b'),('str','q0, [x2]')])

class TestAdmission(unittest.TestCase):
    def test_reject_non_buffer_and_alignment_forms(self):
        ld=decode_sse2_text('movdqu','xmm0, xmmword ptr [rdi]')
        st=decode_sse2_text('movdqu','xmmword ptr [rdx], xmm0')
        bad=[
            (decode_sse2_text('movdqa','xmm0, xmmword ptr [rdi]'),st),
            (decode_sse2_text('movdqu','xmm0, xmmword ptr [rdx]'),st),
            (ld,decode_sse2_text('movdqu','xmmword ptr [rdi], xmm0')),
            (ld,st,st),
            (st,),
            (ld,),
            (ld,decode_neon_text('ldr','q0, [x0]'),st),
        ]
        for ops in bad:
            with self.subTest(ops=ops),self.assertRaises(UnsupportedVector):emit_vector_c(ops,'sse2')
        with self.assertRaises(UnsupportedVector):emit_vector_c((ld,st),'sse2',mode='unknown')

class TestNativeVectorC(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if HOST!='x86_64' or any(shutil.which(t) is None for t in ('as','objcopy','gcc')):
            raise unittest.SkipTest('requires x86-64 native GCC and GNU binutils for independent owned SSE2 oracle')
        if importlib.util.find_spec('capstone') is None:raise unittest.SkipTest('Capstone unavailable')
        cls.temp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.temp.cleanup);cls.work=Path(cls.temp.name)
        cls.env=os.environ.copy()
        cls.env.setdefault('ZIG_LOCAL_CACHE_DIR',str(cls.work/'zig-local'))
        cls.env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(cls.work/'zig-global'))
        cls.cases=[]
        for name in ('vector_checksum_sse2','vector_wide_sse2'):
            obj=cls.work/(name+'.o');raw=cls.work/(name+'.bin');exe=cls.work/name
            cls.checked(['as','--64','-o',obj,FIXTURES/(name+'.S')])
            cls.checked(['objcopy','-O','binary','-j','.text',obj,raw])
            code=raw.read_bytes()
            # A single explicit plain near ret terminates the owned SysV function.
            if not code or code[-1]!=0xC3:raise AssertionError('owned SSE2 fixture must end with plain ret')
            ops=decode_program(code[:-1],'sse2')
            cls.checked(['gcc','-std=c11','-O2','-static','-DOWNED_SSE2',DRIVER,obj,'-o',exe])
            verify_target(exe,'x86_64')
            native=cls.checked([exe]).stdout;ref=expected_bytes(ops,'sse2')
            if len(native)!=64*16 or native!=ref:raise AssertionError('independent native SSE2 oracle differs from typed reference')
            cls.cases.append((name,ops,'sse2',native))
            if name=='vector_checksum_sse2':
                neon=neon_checksum()
                if expected_bytes(neon,'neon')!=native:raise AssertionError('NEON reference differs from native SSE2 oracle')
                cls.cases.append(('vector_checksum_neon',neon,'neon',native))
    @classmethod
    def checked(cls,args):
        p=subprocess.run([str(x) for x in args],capture_output=True,env=cls.env,timeout=180)
        if p.returncode!=0:raise AssertionError(f'command failed ({p.returncode}): {args}\n{p.stderr.decode(errors="replace")}')
        return p
    def check_target(self,target,mode):
        emu=None if target==HOST else (shutil.which('qemu-'+target) or shutil.which('qemu-'+target+'-static'))
        if target!=HOST and not emu:self.skipTest('QEMU-user target execution unavailable: '+target)
        try:cc=compiler_for(target)
        except RuntimeError as exc:self.skipTest(str(exc))
        for name,ops,isa,expected in self.cases:
            with self.subTest(name=name,target=target,mode=mode):
                c=self.work/f'{name}-{target}-{mode}.c';exe=self.work/f'{name}-{target}-{mode}'
                c.write_text(emit_vector_c(ops,isa,mode=mode),encoding='utf-8')
                self.checked([*cc,'-std=c11','-O2','-static',c,DRIVER,'-o',exe])
                verify_target(exe,target)
                p=self.checked(([emu] if emu else [])+[exe])
                self.assertEqual(len(p.stdout),64*16)
                self.assertEqual(p.stdout,expected)
                self.assertEqual(p.stderr,b'')
    def test_native_scalar(self):self.check_target('x86_64','scalar')
    def test_native_vector(self):self.check_target('x86_64','vector')
    def test_aarch64_scalar(self):self.check_target('aarch64','scalar')
    def test_aarch64_vector(self):self.check_target('aarch64','vector')

if __name__=='__main__':unittest.main()
