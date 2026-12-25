"""CRC contract, universal formula proof and guarded owned hardware oracle."""
import importlib.util
import os
from pathlib import Path
import platform
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from chimera.crc_contract import (CRCContract,IEEE,CASTAGNOLI,UnsupportedCRC,MASK32,
    byte_table,step_bitwise,step_table,checksum,select_hardware_byte)
from chimera.verify.crc_table_proof import prove_table_step
from chimera.__main__ import compiler_for,verify_target

FIXTURES=Path(__file__).parent/'fixtures'
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())

class TestCRCContract(unittest.TestCase):
    def test_standard_vectors_and_explicit_state(self):
        for c,want in [(IEEE,0xCBF43926),(CASTAGNOLI,0xE3069283)]:
            self.assertEqual(checksum(c,b'123456789'),want)
            self.assertEqual(checksum(c,b'123456789',table=True),want)
            self.assertEqual(checksum(c,b''),0)
            custom=CRCContract(c.algorithm,c.reflected_polynomial,seed=7,final_xor=11)
            self.assertEqual(checksum(custom,b''),7^11)
            self.assertEqual(checksum(custom,b'x'),step_bitwise(custom,7,ord('x'))^11)
            self.assertNotEqual(checksum(c,b'123456789'),checksum(c,b'987654321'))
    def test_differential_table_and_ieee_oracle(self):
        rng=random.Random(628)
        for c in (IEEE,CASTAGNOLI):
            table=byte_table(c.reflected_polynomial)
            self.assertEqual(len(table),256)
            for i,v in enumerate(table):self.assertEqual(v,step_bitwise(c,0,i))
            for _ in range(2048):
                state=rng.getrandbits(32);byte=rng.randrange(256)
                self.assertEqual(step_table(c,state,byte),step_bitwise(c,state,byte))
        for n in range(128):
            data=bytes(rng.randrange(256) for _ in range(n))
            self.assertEqual(checksum(IEEE,data),zlib.crc32(data))
            self.assertEqual(checksum(IEEE,data,table=True),zlib.crc32(data))
    def test_hardware_eligibility_and_rejections(self):
        self.assertEqual(select_hardware_byte(CASTAGNOLI,'x86_64').required_feature,'sse4.2')
        self.assertEqual(select_hardware_byte(IEEE,'aarch64').mnemonic,'crc32b')
        self.assertEqual(select_hardware_byte(CASTAGNOLI,'aarch64').mnemonic,'crc32cb')
        with self.assertRaisesRegex(UnsupportedCRC,'Castagnoli'):select_hardware_byte(IEEE,'x86_64')
        for kwargs in [{'operand_bits':32},{'operand_bits':64},{'state_form':'finalized'},{'input_order':'reversed'}]:
            with self.subTest(kwargs=kwargs),self.assertRaises(UnsupportedCRC):select_hardware_byte(CASTAGNOLI,'x86_64',**kwargs)
        for kwargs in [{'width':64},{'reflected':False},{'input_order':'big-endian-word'},{'seed':-1},{'final_xor':1<<32}]:
            with self.subTest(kwargs=kwargs),self.assertRaises(UnsupportedCRC):CRCContract('ieee',IEEE.reflected_polynomial,**kwargs)
        with self.assertRaises(UnsupportedCRC):CRCContract('ieee',CASTAGNOLI.reflected_polynomial)
        with self.assertRaises(UnsupportedCRC):select_hardware_byte(CASTAGNOLI,'riscv64')
        for state,byte in [(-1,0),(1<<32,0),(0,256),(0,-1),(True,0)]:
            with self.assertRaises(UnsupportedCRC):step_table(IEEE,state,byte)
    def test_universal_formula_proof(self):
        self.assertEqual(prove_table_step(None).status,'UNSUPPORTED')
        if importlib.util.find_spec('z3') is None:self.skipTest('Z3 unavailable; no universal proof claim')
        for c in (IEEE,CASTAGNOLI):
            proof=prove_table_step(c)
            self.assertEqual(proof.status,'PROVEN_EQUIVALENT',proof.reason)
            self.assertIsNone(proof.counterexample)

def executable_sections(path):
    """Inspect the exact compiler-produced owned ELF64 relocatable object."""
    raw=path.read_bytes()
    if raw[:7]!=b'\x7fELF\x02\x01\x01' or len(raw)<64:raise AssertionError('expected little-endian ELF64 object')
    if struct.unpack_from('<H',raw,16)[0]!=1:raise AssertionError('expected ELF relocatable')
    shoff=struct.unpack_from('<Q',raw,40)[0];entsize,num=struct.unpack_from('<HH',raw,58)
    if entsize!=64 or not num or shoff+entsize*num>len(raw):raise AssertionError('invalid section table')
    result=[]
    for i in range(num):
        sec=shoff+i*entsize;kind=struct.unpack_from('<I',raw,sec+4)[0]
        flags=struct.unpack_from('<Q',raw,sec+8)[0]
        off,size=struct.unpack_from('<QQ',raw,sec+24)
        if kind==1 and flags&4 and size:
            if off+size>len(raw):raise AssertionError('truncated executable section')
            result.append(raw[off:off+size])
    if not result:raise AssertionError('compiler object has no executable code')
    return result

def input_cases():
    for i in range(1024):
        state=((0x9e3779b9*i)^(i<<17)^0xa5a5a5a5)&MASK32
        if i<3:state=(0,MASK32,0x80000000)[i]
        yield state,(i*29+7)&255

class TestNativeCRC(unittest.TestCase):
    def setUp(self):
        if importlib.util.find_spec('capstone') is None:self.skipTest('Capstone unavailable; cannot verify emitted CRC instruction')
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.work=Path(self.temp.name)
        self.env=os.environ.copy()
        self.env.setdefault('ZIG_LOCAL_CACHE_DIR',str(self.work/'zig-local'))
        self.env.setdefault('ZIG_GLOBAL_CACHE_DIR',str(self.work/'zig-global'))
    def run_cmd(self,args,input=None):
        return subprocess.run([str(a) for a in args],input=input,capture_output=True,env=self.env,timeout=180)
    def checked(self,args):
        r=self.run_cmd(args);self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r
    def inspect_steps(self,obj,target):
        from capstone import Cs,CS_ARCH_X86,CS_ARCH_ARM64,CS_MODE_64,CS_MODE_LITTLE_ENDIAN
        machine=struct.unpack_from('<H',obj.read_bytes(),18)[0]
        self.assertEqual(machine,62 if target=='x86_64' else 183)
        cap=Cs(CS_ARCH_X86,CS_MODE_64) if target=='x86_64' else Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
        cap.detail=True
        instructions=[i for sec in executable_sections(obj) for i in cap.disasm(sec,0)]
        if target=='x86_64':
            self.assertTrue(any(i.mnemonic=='crc32' and len(i.operands)==2 and i.operands[1].size==1 for i in instructions),'missing actual byte CRC32 instruction')
        else:
            names={i.mnemonic for i in instructions}
            self.assertTrue({'crc32b','crc32cb'}<=names,f'missing actual AArch64 CRC opcodes: {names}')
    def check_target(self,target):
        if target=='x86_64' and HOST!='x86_64':self.skipTest('native x86-64 hardware fixture requires x86-64 host')
        emu=None if HOST==target else (shutil.which('qemu-'+target) or shutil.which('qemu-'+target+'-static'))
        if HOST!=target and emu is None:self.skipTest('target runtime unavailable')
        try:cc=compiler_for(target)
        except RuntimeError as exc:self.skipTest(str(exc))
        if target=='x86_64':
            baseline=feature=['-march=x86-64','-mno-sse4.2']
        else:
            for baseline,feature in ((['-march=armv8-a'],['-march=armv8-a+crc']),(['-mcpu=generic-crc'],['-mcpu=generic+crc'])):
                probe=self.run_cmd([*cc,*feature,'-dM','-E','-x','c','-'],input=b'')
                baseline_probe=self.run_cmd([*cc,*baseline,'-dM','-E','-x','c','-'],input=b'')
                if not probe.returncode and b'__ARM_FEATURE_CRC32' in probe.stdout and not baseline_probe.returncode and b'__ARM_FEATURE_CRC32' not in baseline_probe.stdout:break
            else:self.skipTest('AArch64 compiler CRC target feature unavailable')
        obj=self.work/'steps.o';driver=self.work/'driver.o';exe=self.work/'crc-owned'
        # Separate driver compilation, deliberately baseline ISA.
        self.checked([*cc,'-std=c11','-O2',*feature,'-c',FIXTURES/'crc_hw_steps.c','-o',obj])
        self.checked([*cc,'-std=c11','-O2',*baseline,'-c',FIXTURES/'crc_hw_driver.c','-o',driver])
        self.inspect_steps(obj,target)
        self.checked([*cc,'-static',driver,obj,'-o',exe]);verify_target(exe,target)
        command=([emu,'-cpu','max'] if emu else [])+[exe]
        p=self.run_cmd(command)
        if p.returncode==77:self.skipTest(p.stderr.decode(errors='replace').strip())
        self.assertEqual(p.returncode,0,p.stderr.decode(errors='replace'))
        self.assertEqual(p.stderr,b'')
        rows=p.stdout.decode().splitlines()
        self.assertEqual(len(rows),1024)
        for row,(state,byte) in zip(rows,input_cases()):
            values=tuple(int(x,16) for x in row.split())
            contracts=(CASTAGNOLI,) if target=='x86_64' else (IEEE,CASTAGNOLI)
            expected=tuple(step_bitwise(c,state,byte) for c in contracts)
            self.assertEqual(values,expected)
            self.assertEqual(values,tuple(step_table(c,state,byte) for c in contracts))
    def test_x86_crc32c_native(self):self.check_target('x86_64')
    def test_aarch64_crc32_and_crc32c(self):self.check_target('aarch64')

if __name__=='__main__':unittest.main()
