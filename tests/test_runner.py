from pathlib import Path
import json,platform,shutil,subprocess,sys,tempfile,unittest
from chimera.__main__ import compiler_for,verify_target
from chimera.runner import execute,make_plan
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
FIXTURE=Path(__file__).parent/'fixtures'/'argv_stdio.c'
HOST={'amd64':'x86_64','arm64':'aarch64'}.get(platform.machine().lower(),platform.machine().lower())
ARGS=['hello world','--literal']
STDOUT=b'argc=3|hello world|--literal\n'
STDERR=b'fixture stderr\n'

def run(argv,timeout=180): return subprocess.run([str(x) for x in argv],cwd=ROOT,capture_output=True,timeout=timeout)
class TestRunner(unittest.TestCase):
    def setUp(self):
        if platform.system()!='Linux' or HOST!='x86_64' or not shutil.which('gcc'): self.skipTest('requires x86-64 Linux GCC')
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.work=Path(self.temp.name)
        self.src=self.work/'argv fixture.elf'
        p=run(['gcc','-std=c11','-O2','-static','-s',FIXTURE,'-o',self.src])
        self.assertEqual(p.returncode,0,p.stderr);verify_target(self.src,'x86_64')
        self.assert_guest_result(run([self.src,*ARGS]))
    def runner(self,action,src,backend,*extra,args=ARGS):
        cmd=[sys.executable,'-m','chimera.runner',action,src,'--backend',backend,*extra]
        if args:cmd+=['--',*args]
        return run(cmd)
    def assert_guest_result(self,p):
        self.assertEqual(p.returncode,37,p.stderr);self.assertEqual(p.stdout,STDOUT);self.assertEqual(p.stderr,STDERR)
    def test_native_plan_and_forwarding(self):
        p=self.runner('plan',self.src,'native');self.assertEqual(p.returncode,0,p.stderr)
        plan=json.loads(p.stdout);self.assertTrue(plan['admitted']);self.assertFalse(plan['executes_guest'])
        self.assertEqual(plan['command'],[str(self.src.resolve()),*ARGS])
        self.assert_guest_result(self.runner('run',self.src,'native','--trust-input'))
    def test_execution_requires_trust(self):
        p=self.runner('run',self.src,'native');self.assertNotEqual(p.returncode,0);self.assertNotEqual(p.returncode,37)
        self.assertNotIn(STDOUT,p.stdout);self.assertNotIn(STDERR,p.stderr)
    def test_complex_libc_is_not_silently_aot(self):
        p=self.runner('plan',self.src,'aot',args=[]);self.assertFalse(json.loads(p.stdout)['admitted'])
        p=self.runner('run',self.src,'aot','--trust-input',args=[]);self.assertNotIn(p.returncode,(0,37,91))
        self.assertNotIn(STDOUT,p.stdout);self.assertNotIn(b'unexpected argc/argv',p.stderr)
    def test_reject_without_launch_and_no_implicit_fallback(self):
        with patch('chimera.runner._child_status',return_value=42) as child:
            self.assertRaises(ValueError,execute,self.src,'native')
            self.assertFalse(child.called)
            make_plan(self.src,'native')
            self.assertFalse(child.called)
            self.assertEqual(execute(self.src,'native',trust_input=True,guest_args=tuple(ARGS)),42)
            child.assert_called_once()
    def check_qemu(self,target):
        qemu=shutil.which('qemu-'+target)
        if not qemu:self.skipTest('QEMU-user for '+target+' not installed')
        try:cc=compiler_for(target)
        except RuntimeError as exc:self.skipTest(str(exc))
        src=self.work/('argv '+target+'.elf')
        p=run([*cc,'-std=c11','-O2','-static','-s',FIXTURE,'-o',src]);self.assertEqual(p.returncode,0,p.stderr)
        verify_target(src,target);self.assert_guest_result(run([qemu,src,*ARGS]))
        p=self.runner('plan',src,'qemu');self.assertEqual(p.returncode,0,p.stderr)
        plan=json.loads(p.stdout);self.assertTrue(plan['admitted']);self.assertEqual(plan['guest_arch'],target)
        self.assertEqual(plan['command'],[str(Path(qemu).resolve()),str(src.resolve()),*ARGS])
        self.assert_guest_result(self.runner('run',src,'qemu','--trust-input'))
    def test_qemu_aarch64_real_libc(self):self.check_qemu('aarch64')
    def test_qemu_riscv64_real_libc(self):self.check_qemu('riscv64')
class TestReleaseMetadata(unittest.TestCase):
    def test_cli_version_matches_package(self):
        from chimera import __version__
        proc = run([sys.executable, '-m', 'chimera', '--version'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.decode().strip(), 'chimera ' + __version__)

    def test_package_registry_and_mcp_version_agree(self):
        from chimera import __version__
        from chimera.mesh_registry import CHIMERA_VERSION
        from chimera.mcp_server import INFO
        self.assertEqual(__version__, '1.7.0')
        self.assertEqual(CHIMERA_VERSION, __version__)
        self.assertEqual(INFO['version'], __version__)
        self.assertIn('version = "' + __version__ + '"', (ROOT / 'pyproject.toml').read_text())

    def test_cli_help_describes_current_release(self):
        from chimera import __version__
        proc = run([sys.executable, '-m', 'chimera', '--help'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(('Chimera v' + __version__).encode(), proc.stdout)
        self.assertIn(b'--version', proc.stdout)

if __name__=='__main__':unittest.main()
