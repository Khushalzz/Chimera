"""Object-only fitness parser and actual owned LLVM/X86 fixture emission."""
from dataclasses import replace
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import z3
from chimera.ir import schema as ir
from chimera.ir.regions import extract_regions
from chimera.ir.region_fitness import EH,SH,SY,isolated_text,compare_text,measure_region_object
from chimera.elf import load_supported_elf
from chimera.lift import lift_image

KINDS={'MACHINE_IDENTICAL','SIZE_IMPROVEMENT_ONLY','SIZE_REGRESSION','MACHINE_DIFFERENT_SIZE_EQUAL'}

def synthetic_object(code=b'\x90\xc3',*,relocated=False,machine=62,kind=1,section=b'.text',symbol_size=None):
    """Tiny relocatable object structure; no execution, only parser tests."""
    names=b'\0'+section+b'\0.shstrtab\0.strtab\0.symtab\0.rela.text\0'
    strings=b'\0chimera_block\0'
    symbols=bytes(SY.size)+SY.pack(1,0x12,0,1,0,len(code) if symbol_size is None else symbol_size)
    body=bytearray(bytes(EH.size));sections=[(0,)*10]
    def add(name,typ,flags,data,link=0,info=0,align=1,entsize=0):
        while len(body)%align:body.append(0)
        off=len(body);body.extend(data)
        sections.append((names.index(name),typ,flags,0,off,len(data),link,info,align,entsize))
    add(section,1,6|(0x10000000 if section.startswith(b'.ltext') else 0),code)
    add(b'.shstrtab',3,0,names)
    add(b'.strtab',3,0,strings)
    add(b'.symtab',2,0,symbols,link=3,info=1,align=8,entsize=SY.size)
    if relocated:add(b'.rela.text',4,0,struct.pack('<QQq',0,(1<<32)|2,0),link=4,info=1,align=8,entsize=24)
    while len(body)%8:body.append(0)
    shoff=len(body)
    for row in sections:body.extend(SH.pack(*row))
    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
    body[:EH.size]=EH.pack(ident,kind,machine,1,0,0,shoff,0,EH.size,0,0,SH.size,len(sections),2)
    return bytes(body)

def identity_fixture():
    r=ir.RegDecl('rax');a,b=ir.Value(0,64),ir.Value(1,64)
    k0,k1,k2=ir.Key(0),ir.Key(1),ir.Key(2)
    def block(k,n):return ir.Block(k,(ir.ReadReg(a,'rax'),ir.Alu(b,'add',a,ir.Const(0,64)),ir.WriteReg('rax',b)),ir.Goto(n))
    return ir.Program((r,),(),(),(),None,k0,(block(k0,k1),block(k1,k2),ir.Block(k2,(),ir.Exit(ir.Const(0,64)))))

class TestRegionFitness(unittest.TestCase):
    def test_text_valid_and_negative_parser(self):
        blob=synthetic_object()
        self.assertEqual(isolated_text(blob,'x86_64-unknown-linux-gnu'),b'\x90\xc3')
        for bad in (blob[:32],blob[:-1],synthetic_object(relocated=True),synthetic_object(machine=183),synthetic_object(kind=2)):
            with self.assertRaises(ValueError):isolated_text(bad,'x86_64-unknown-linux-gnu')
        # Code without a matching function symbol cannot masquerade as a block.
        with self.assertRaises(ValueError):isolated_text(blob.replace(b'chimera_block',b'other___block'),'x86_64-unknown-linux-gnu')

    def test_x86_large_text_requires_exact_full_function(self):
        host='x86_64-unknown-linux-gnu'
        for section in (b'.ltext',b'.ltext.chimera_block'):
            self.assertEqual(isolated_text(synthetic_object(section=section),host),b'\x90\xc3')
        for bad in (synthetic_object(section=b'.ltextX'),
                    synthetic_object(section=b'.custom_exec'),
                    synthetic_object(section=b'.ltext',symbol_size=1),
                    synthetic_object(section=b'.ltext',relocated=True)):
            with self.assertRaises(ValueError):isolated_text(bad,host)
        with self.assertRaises(ValueError):
            isolated_text(synthetic_object(section=b'.ltext',machine=183),'aarch64-unknown-linux-gnu')

    def test_size_and_hash_classifications(self):
        self.assertEqual(compare_text(b'ab',b'ab').status,'MACHINE_IDENTICAL')
        self.assertEqual(compare_text(b'abc',b'ab').status,'SIZE_IMPROVEMENT_ONLY')
        self.assertEqual(compare_text(b'ab',b'abc').status,'SIZE_REGRESSION')
        f=compare_text(b'ab',b'ac');self.assertEqual(f.status,'MACHINE_DIFFERENT_SIZE_EQUAL')
        self.assertNotEqual(f.baseline_sha256,f.candidate_sha256)
        self.assertEqual(f.reason,'latency not measured')
        with self.assertRaises(ValueError):compare_text(b'',b'a')

    def assert_measured(self,f):
        self.assertIn(f.status,KINDS,f.reason)
        self.assertGreater(f.baseline_bytes,0);self.assertGreater(f.candidate_bytes,0)
        self.assertEqual(len(f.baseline_sha256),64);self.assertEqual(len(f.candidate_sha256),64)
        self.assertTrue(f.target);self.assertEqual(f.reason,'latency not measured')

    def test_real_llvm_object_only_no_mcjit(self):
        p=identity_fixture()
        with patch('llvmlite.binding.create_mcjit_compiler',side_effect=AssertionError('MCJIT must not be called')):
            f=measure_region_object(p,ir.Key(0))
        self.assert_measured(f);self.assertEqual(p,identity_fixture())
        self.assertEqual(measure_region_object(p,ir.Key(2)).status,'UNSUPPORTED')

    def test_owned_c_fixture_object_measurement(self):
        fix=Path(__file__).parent/'fixtures'
        flags=['-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector','-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-optimize-sibling-calls']
        def run(cmd):
            p=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=120)
            self.assertEqual(p.returncode,0,p.stderr)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);entry=root/'entry.o';obj=root/'crc.o';exe=root/'crc'
            run(['as','--64','-o',entry,fix/'c_entry.S'])
            run(['gcc','-c','-O2',*flags,fix/'c_crc32.c','-o',obj])
            run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',exe,entry,obj])
            p=lift_image(load_supported_elf(exe))
            # ELF is just lifted. Neither original nor any native region is executed.
            results=[]
            with patch('llvmlite.binding.create_mcjit_compiler',side_effect=AssertionError('MCJIT must not be called')):
                for r in extract_regions(p,max_regions=16):
                    m=measure_region_object(p,r.flattened.key);results.append(m)
                    if m.status in KINDS:break
            self.assertTrue(any(m.status in KINDS for m in results),results)
            self.assert_measured(results[-1])

if __name__=='__main__':unittest.main()
