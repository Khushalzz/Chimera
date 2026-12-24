"""Own fixture CLI regressions for opt-in shared-engine handling."""
import json
from pathlib import Path
import platform,shutil,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from chimera import dbt
from chimera.runner import make_plan,execute
ROOT=Path(__file__).resolve().parents[1]
class SharedEngineCLITests(unittest.TestCase):
    def setUp(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('Linux x86-64 with GNU binutils required')
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        obj=Path(td.name)/'fixture.o';self.elf=Path(td.name)/'owned-write'
        src=ROOT/'tests'/'fixtures'/'write.S'
        for cmd in (['as','--64','-o',obj,src],
                    ['ld','-m','elf_x86_64','-static','-s','--build-id=none','-o',self.elf,obj]):
            subprocess.run([str(x) for x in cmd],capture_output=True,check=True,timeout=30)
    def cli(self,action,backend,*options):
        return subprocess.run([sys.executable,'-m','chimera',action,str(self.elf),'--backend',backend,*options],
                              cwd=ROOT,capture_output=True,check=False,timeout=60)
    def test_dbts_plan_and_run_exact_parity(self):
        available,why=dbt.backend_status()
        if not available:self.skipTest(why)
        with patch('chimera.dbt.execute',side_effect=AssertionError('plan cannot execute')):
            plan=make_plan(self.elf,'dbt',shared_engine=True)
            self.assertTrue(plan['admitted']);self.assertTrue(plan['shared_engine']);self.assertFalse(plan['executes_guest'])
        for opts,mode in (((),False),(('--shared-engine',),True)):
            plan=self.cli('plan','dbt',*opts)
            self.assertEqual(plan.returncode,0,plan.stderr)
            doc=json.loads(plan.stdout);self.assertEqual(doc['shared_engine'],mode)
            self.assertFalse(doc['executes_guest'])
            r=self.cli('run','dbt','--trust-input',*opts)
            self.assertEqual((r.returncode,r.stdout,r.stderr),(0,b'CHIMERA AOT\n',b''))
    def test_reject_non_dbt_and_require_trust(self):
        for backend in ('native','qemu','aot'):
            plan=self.cli('plan',backend,'--shared-engine')
            self.assertEqual(plan.returncode,1)
            doc=json.loads(plan.stdout);self.assertFalse(doc['admitted']);self.assertIn('only for dbt',doc['reason'])
            with patch('chimera.runner._child_status',side_effect=AssertionError('must not launch')):
                with self.assertRaisesRegex(ValueError,'only for dbt'):
                    execute(self.elf,backend,trust_input=True,shared_engine=True)
        r=self.cli('run','dbt','--shared-engine')
        self.assertEqual(r.returncode,1);self.assertIn(b'--trust-input',r.stderr)
    def test_existing_guest_option_checks(self):
        for opts in (('--guest-entry','--stdin-text','hello'),('--','arg')):
            plan=self.cli('plan','dbt','--shared-engine',*opts)
            self.assertEqual(plan.returncode,1)
            self.assertFalse(json.loads(plan.stdout)['admitted'])
if __name__=='__main__':unittest.main()
