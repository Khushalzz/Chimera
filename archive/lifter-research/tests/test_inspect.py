import json
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]

class InspectTests(unittest.TestCase):
    def setUp(self):
        if platform.machine().lower() not in ('x86_64','amd64') or not shutil.which('as') or not shutil.which('ld'):
            self.skipTest('x86-64 GNU binutils required')
    def fixture(self, name, directory):
        obj=directory/(name+'.o'); elf=directory/name
        subprocess.run(['as','--64','-o',str(obj),str(ROOT/'tests/fixtures'/f'{name}.S')],check=True)
        subprocess.run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)],check=True)
        return elf
    def test_admitted_and_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name,expected in [('exit42',True),('unsupported',False)]:
                with self.subTest(name=name):
                    elf=self.fixture(name,pathlib.Path(tmp))
                    result=subprocess.run([sys.executable,'-m','chimera.inspect',str(elf)],cwd=ROOT,capture_output=True,text=True,check=False)
                    self.assertEqual(result.returncode,0 if expected else 1)
                    report=json.loads(result.stdout); self.assertEqual(report['admitted'],expected)
                    self.assertTrue(report['segments']); self.assertTrue(report['reason'])
                    self.assertEqual(report['targets'],['x86_64','aarch64','riscv64'] if expected else [])

if __name__=='__main__': unittest.main()
