"""Owned synthetic IR fixtures for lazy DBT and differential checks."""
from dataclasses import replace
import unittest,struct,tempfile
from pathlib import Path
from unittest.mock import patch
from chimera import dbt
from chimera.elf import Segment,PF_R,PF_W,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.ir import schema as s
from chimera.ir.reference import ir_eval

K0,K1,K2=s.Key(0x1000),s.Key(0x1004),s.Key(0x1008)
MASK=s.mask(64)
C=lambda x:s.Const(x,64)
V=lambda i:s.Value(i,64)
BOOL=lambda i:s.Value(i,'bool')

def program(blocks,initial=(),segments=()):
    return s.Program((s.RegDecl('n'),s.RegDecl('total')),tuple(initial),(),tuple(segments),None,K0,tuple(blocks))

def loop():
    return program((
        s.Block(K0,(s.WriteReg('n',C(5)),s.WriteReg('total',C(0))),s.Goto(K1)),
        s.Block(K1,(s.ReadReg(V(0),'n'),s.ReadReg(V(1),'total'),
             s.Alu(V(2),'add',V(1),V(0)),s.WriteReg('total',V(2)),
             s.Alu(V(3),'sub',V(0),C(1),(('zero',BOOL(4)),)),
             s.WriteReg('n',V(3)),s.WriteFlag('ZF',BOOL(4)),s.ReadFlag(BOOL(5),'ZF')),
             s.Branch(BOOL(5),K2,K1)),
        s.Block(K2,(s.ReadReg(V(0),'total'),),s.Exit(V(0))),
    ))

def writing(addr=0x2000,fd=1,count=4):
    return program((
        s.Block(K0,(),s.Syscall('write',(C(fd),C(addr),C(count)),'n',K1)),
        s.Block(K1,(s.ReadReg(V(0),'n'),),s.Exit(V(0))),
    ),segments=(Segment(0x2000,b'ABC\n',4,PF_R),))

class AdmissionTests(unittest.TestCase):
    def test_reject_dynamic_calls_before_compile(self):
        p=replace(program((s.Block(K0,(),s.DynamicCall(K1,K2,'n')),
            s.Block(K1,(),s.DynamicRet((K2,),'n')),s.Block(K2,(),s.Exit(C(0))))),stack=s.Stack(0x3000,16))
        with patch('chimera.dbt._compile',side_effect=AssertionError('must not compile')):
            with self.assertRaises(dbt.DBTUnsupported):dbt.execute(p)
    def test_bad_edge(self):
        p=program((s.Block(K0,(),s.Goto(K1)),))
        with self.assertRaises(ValueError):dbt.admit(p)

available,reason=dbt.backend_status()
@unittest.skipUnless(available,reason)
class RuntimeTests(unittest.TestCase):
    def differential(self,p):
        a=dbt.execute(p);b=ir_eval(p)
        self.assertEqual((a.status,a.stdout,a.stderr),(b.status,b.stdout,b.stderr))
        self.assertEqual(a.fault,b.fault)
        return a
    def test_shared_engine_parity_and_run_isolation(self):
        # The same host symbol indices belong to different run-local programs.
        cases=(loop(),writing(),writing(addr=0x1fff),writing(fd=9),
               program((s.Block(K0,(),s.Exit(C(81))),)),
               program((s.Block(K0,(s.ReadReg(V(0),'n'),),s.Exit(V(0))),)))
        for p in cases+tuple(reversed(cases)):
            with self.subTest(program=p):
                self.assertEqual(dbt.execute(p,shared_engine=True),dbt.execute(p,shared_engine=False))
        p=program((s.Block(K0,(),s.Goto(K0)),))
        self.assertEqual(dbt.execute(p,max_steps=4,shared_engine=True),
                         dbt.execute(p,max_steps=4,shared_engine=False))

    def test_shared_engine_distinct_contexts_and_live_modules(self):
        a=s.Key(0x2000,(K1.pc,));b=s.Key(0x2000,(K2.pc,))
        p=replace(program((
            s.Block(K0,(),s.Call(a,K1.pc,'n')),
            s.Block(K1,(),s.Call(b,K2.pc,'n')),
            s.Block(K2,(s.ReadReg(V(0),'total'),),s.Exit(V(0))),
            s.Block(a,(s.WriteReg('total',C(40)),),s.Ret(K1,K1.pc,'n')),
            s.Block(b,(s.ReadReg(V(0),'total'),s.Alu(V(1),'add',V(0),C(2)),s.WriteReg('total',V(1))),s.Ret(K2,K2.pc,'n')),
        ),initial=(('n',0x3020,MASK),)),stack=s.Stack(0x3000,32))
        r=dbt.execute(p,shared_engine=True)
        self.assertEqual(r,dbt.execute(p,shared_engine=False))
        self.assertEqual((r.status,r.compiled_blocks),(42,5))

    def test_shared_engine_releases_after_success_and_compile_failure(self):
        created=[];real=dbt.SharedEngine
        def factory():
            engine=real();created.append(engine);return engine
        with patch('chimera.dbt.SharedEngine',side_effect=factory):
            self.assertEqual(dbt.execute(loop(),shared_engine=True).status,15)
            self.assertIsNone(created[-1].engine);self.assertIsNone(created[-1].backend)
            original=dbt._compile;native=[]
            def compile_once(*args):
                if native:raise RuntimeError('injected compile failure')
                block=original(*args);native.append(block);return block
            with patch('chimera.dbt._compile',side_effect=compile_once):
                with self.assertRaisesRegex(RuntimeError,'injected compile failure'):
                    dbt.execute(loop(),shared_engine=True)
            self.assertIsNone(native[0].fn);self.assertIsNone(native[0].engine)
            self.assertIsNone(created[-1].engine);self.assertFalse(created[-1].symbols)
            self.assertEqual(dbt.execute(loop(),shared_engine=True).status,15)

    def test_loop_native_cache(self):
        result=self.differential(loop())
        self.assertEqual(result.status,15)
        self.assertEqual(result.compiled_blocks,3)
        self.assertEqual(dict(result.hot_counts)[K1.pc],5)
    def test_owned_binary_lifting(self):
        # Self-authored x86 sum loop and AArch64 exit42. No native guest execution.
        x86=bytes.fromhex('b800000000 b905000000 01c8 83e901 83f900 75f6 89c7 b83c000000 0f05')
        arm=struct.pack('<3I',0xd2800540,0xd2800ba8,0xd4000001)
        # Owned one-call fixtures. x86: mov edi,40 / call leaf / exit / add edi,2 / ret.
        call_x86=bytes.fromhex('bf28000000 e807000000 b83c000000 0f05 83c702 c3')
        call_arm=struct.pack('<6I',0xd2800500,0x94000003,0xd2800ba8,0xd4000001,0x91000800,0xd65f03c0)
        with tempfile.TemporaryDirectory() as td:
            for machine,payload,expected in ((62,x86,15),(183,arm,42),(62,call_x86,42),(183,call_arm,42)):
                with self.subTest(machine=machine):
                    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
                    eh=struct.pack('<16sHHIQQQIHHHHHH',ident,2,machine,1,0x400000,64,0,0,64,56,1,0,0,0)
                    ph=struct.pack('<IIQQQQQQ',1,PF_R|PF_X,0x200,0x400000,0,len(payload),len(payload),1)
                    path=Path(td)/f'owned-{machine}.elf';path.write_bytes((eh+ph).ljust(0x200,b'\0')+payload)
                    p=lift_image(load_supported_elf(path));result=self.differential(p)
                    self.assertEqual(result.status,expected)
    def test_checked_write(self):
        result=self.differential(writing())
        self.assertEqual((result.stdout,result.status),(b'ABC\n',4))
        for p in (writing(addr=0x1fff),writing(addr=0x2002),writing(fd=9)):
            result=dbt.execute(p);self.assertEqual(result.status,125);self.assertIsNotNone(result.fault)
            self.assertEqual(result.stdout,b'')
        result=dbt.execute(writing(),output_limit=2)
        self.assertEqual(result.status,125);self.assertEqual(result.stdout,b'')
    def test_checked_memory_bss_and_byte_order(self):
        bss=s.Value(0,32);first=s.Value(1,16);actual=s.Value(2,32);ok=s.Value(3,'bool');status=V(4)
        p=program((
            s.Block(K0,(s.Load(bss,C(0x2008)),s.Load(first,C(0x2000)),
                s.Store(C(0x2004),s.Const(0x44332211,32)),s.Store(C(0x2006),s.Const(0xaa,8)),
                s.Load(actual,C(0x2004)),s.Alu(s.Value(5,32),'sub',actual,s.Const(0x44aa2211,32),(('zero',ok),)),
                s.Alu(s.Value(6,32),'sub',bss,s.Const(0,32),(('zero',BOOL(7)),)),
                s.Alu(s.Value(8,16),'sub',first,s.Const(0x201,16),(('zero',BOOL(9)),)),
                s.Select(status,ok,C(1),C(9)),s.Select(V(10),BOOL(7),status,C(9)),
                s.Select(V(11),BOOL(9),V(10),C(9))),s.Syscall('write',(V(11),C(0x2004),C(4)),'n',K1)),
            s.Block(K1,(),s.Exit(C(42))),
        ),segments=(Segment(0x2000,b'\x01\x02',16,PF_R|PF_W),))
        r=self.differential(p)
        self.assertEqual((r.status,r.stdout,r.memory_reads,r.memory_writes),(42,b'\x11\x22\xaa\x44',3,2))
    def test_memory_faults_stop_block(self):
        # Fault handling must not proceed to the following write syscall.
        for addr,flags in ((0x2000,PF_R),(0x2002,PF_R|PF_W),(0x1fff,PF_R|PF_W),((1<<64)-1,PF_R|PF_W)):
            p=program((
                s.Block(K0,(s.Store(C(addr),s.Const(7,32)),),s.Syscall('write',(C(1),C(0x2000),C(4)),'n',K1)),
                s.Block(K1,(),s.Exit(C(42))),
            ),segments=(Segment(0x2000,b'ABCD',4,flags),))
            with self.subTest(addr=addr,flags=flags):
                r=self.differential(p);self.assertEqual(r.status,125);self.assertEqual(r.stdout,b'')
                self.assertEqual(r.memory_writes,0);self.assertEqual(r.compiled_blocks,1)
        for addr in (0x2000,0x2003):
            p=program((s.Block(K0,(s.Load(V(0),C(addr)),),s.Exit(V(0))),),segments=(Segment(0x2000,b'ABCD',4,PF_R),))
            r=self.differential(p);self.assertEqual(r.status,125);self.assertEqual(r.memory_reads,0)
    def test_synthetic_stack_definedness(self):
        val=s.Value(0,8);wide=V(1)
        p=replace(program((s.Block(K0,(s.Store(C(0x3004),s.Const(42,8)),s.Load(val,C(0x3004)),s.Cast(wide,val,'zext')),s.Exit(wide)),)),stack=s.Stack(0x3000,16))
        r=self.differential(p);self.assertEqual((r.status,r.memory_reads,r.memory_writes),(42,1,1))
        p=replace(program((s.Block(K0,(s.Store(C(0x3004),s.Const(42,8)),s.Load(V(0),C(0x3004))),s.Exit(V(0))),)),stack=s.Stack(0x3000,16))
        r=self.differential(p);self.assertEqual(r.status,125);self.assertIn('undefined synthetic stack',r.fault)
        self.assertEqual((r.memory_reads,r.memory_writes),(0,1))
    def test_owned_bitcount_c(self):
        import platform,shutil,subprocess
        cc=shutil.which('gcc')
        if not cc or platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64'):
            self.skipTest('native x86-64 Linux GCC required for C fixture')
        source=Path(__file__).parent/'fixtures'/'dbt_bitcount.c'
        with tempfile.TemporaryDirectory() as td:
            elf=Path(td)/'owned-bitcount'
            subprocess.run([cc,'-O2','-ffreestanding','-fno-builtin','-fno-tree-vectorize','-fno-unroll-loops',
                '-fno-stack-protector','-fno-pie','-no-pie','-nostdlib','-static','-Wl,-e,_start','-Wl,--build-id=none',
                '-s',str(source),'-o',str(elf)],capture_output=True,check=True,timeout=30)
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            p=lift_image(load_supported_elf(elf));r=self.differential(p)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(32,b'',b''))
            self.assertEqual((r.status,r.stdout,r.stderr),(native.returncode,native.stdout,native.stderr))
            self.assertGreater(r.memory_reads,0);self.assertGreater(r.memory_writes,0);self.assertGreater(max(dict(r.hot_counts).values()),1)
    def test_owned_static_call_assembly(self):
        import platform,shutil,subprocess
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native x86-64 Linux GNU binutils required')
        source=Path(__file__).parent/'fixtures'/'dbt_static_call.S'
        with tempfile.TemporaryDirectory() as td:
            obj=Path(td)/'call.o';elf=Path(td)/'owned-call'
            for command in (['as','--64','-o',str(obj),str(source)],
                ['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(command,capture_output=True,check=True,timeout=30)
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            result=self.differential(lift_image(load_supported_elf(elf)))
            self.assertEqual((native.returncode,native.stdout,native.stderr),(42,b'',b''))
            self.assertEqual((result.status,result.stdout,result.stderr),(native.returncode,native.stdout,native.stderr))
            self.assertEqual((result.memory_reads,result.memory_writes),(2,2))
    def test_static_call_contexts_and_push_pop(self):
        a=s.Key(0x2000,(K1.pc,));b=s.Key(0x2000,(K2.pc,))
        effects=(s.Push64('n',C(2)),s.Pop64(V(0),'n'),s.ReadReg(V(1),'total'),
                 s.Alu(V(2),'add',V(0),V(1)),s.WriteReg('total',V(2)))
        p=replace(program((
            s.Block(K0,(),s.Call(a,K1.pc,'n')),s.Block(K1,(),s.Call(b,K2.pc,'n')),
            s.Block(K2,(s.ReadReg(V(0),'total'),),s.Exit(V(0))),
            s.Block(a,effects,s.Ret(K1,K1.pc,'n')),s.Block(b,effects,s.Ret(K2,K2.pc,'n')),
        ),initial=(('n',0x3020,MASK),('total',38,MASK))),stack=s.Stack(0x3000,32))
        result=self.differential(p)
        self.assertEqual((result.status,result.compiled_blocks,result.memory_reads,result.memory_writes),(42,5,4,4))
        self.assertEqual(dict(result.hot_counts)[0x2000],2)
    def test_link_call_without_guest_stack(self):
        target=s.Key(0x2000,(K1.pc,))
        p=program((
            s.Block(K0,(),s.LinkCall(target,K1.pc,'n')),
            s.Block(target,(s.WriteReg('total',C(42)),),s.LinkRet(K1,K1.pc,'n')),
            s.Block(K1,(s.ReadReg(V(0),'total'),),s.Exit(V(0))),
        ))
        result=self.differential(p)
        self.assertEqual((result.status,result.memory_reads,result.memory_writes),(42,0,0))
    def test_return_mismatch_rejects_continuation(self):
        target=s.Key(0x2000,(K1.pc,))
        p=replace(program((
            s.Block(K0,(),s.Call(target,K1.pc,'n')),
            s.Block(target,(s.Store(C(0x3018),C(0x9999)),),s.Ret(K1,K1.pc,'n')),
            s.Block(K1,(),s.Exit(C(42))),
        ),initial=(('n',0x3020,MASK),)),stack=s.Stack(0x3000,32))
        result=self.differential(p)
        self.assertEqual(result.status,125);self.assertIn('return continuation mismatch',result.fault)
        self.assertNotIn(K1.pc,dict(result.hot_counts))
        p=program((
            s.Block(K0,(),s.LinkCall(target,K1.pc,'n')),
            s.Block(target,(s.WriteReg('n',C(0x9999)),),s.LinkRet(K1,K1.pc,'n')),
            s.Block(K1,(),s.Exit(C(42))),
        ))
        result=self.differential(p);self.assertEqual(result.status,125)
        self.assertNotIn(K1.pc,dict(result.hot_counts))
    def test_stack_bounds_and_undefined_pop(self):
        for sp,effect in ((0x3000,s.Push64('n',C(1))),(0x3020,s.Pop64(V(0),'n')),(0x3000,s.Pop64(V(0),'n'))):
            p=replace(program((s.Block(K0,(effect,),s.Exit(C(42))),),initial=(('n',sp,MASK),)),stack=s.Stack(0x3000,32))
            r=self.differential(p);self.assertEqual(r.status,125)
            self.assertEqual((r.memory_reads,r.memory_writes),(0,0))
        target=s.Key(0x2000,(K1.pc,))
        p=replace(program((s.Block(K0,(),s.Call(target,K1.pc,'n')),s.Block(target,(),s.Ret(K1,K1.pc,'n')),
            s.Block(K1,(),s.Exit(C(42)))),initial=(('n',0x3000,MASK),)),stack=s.Stack(0x3000,32))
        r=self.differential(p);self.assertEqual(r.status,125);self.assertNotIn(target.pc,dict(r.hot_counts))
    def test_step_budget_and_bad_successor(self):
        p=program((s.Block(K0,(),s.Goto(K0)),))
        r=dbt.execute(p,max_steps=4)
        self.assertEqual((r.status,r.compiled_blocks),(125,1))
        self.assertIn('budget',r.fault)
        with patch('chimera.dbt._compile', return_value=lambda state:2):
            r=dbt.execute(loop())
        self.assertEqual(r.status,125);self.assertIn('unapproved',r.fault)
    def test_undefined_state(self):
        p=program((s.Block(K0,(s.ReadReg(V(0),'n'),),s.Exit(V(0))),))
        r=dbt.execute(p)
        self.assertEqual(r.status,125);self.assertIn('undefined',r.fault)
    def test_partial_register_and_cast(self):
        byte=s.Value(0,8);wide=V(1);full=V(2)
        p=program((s.Block(K0,(s.WriteReg('n',s.Const(0x12,8),'merge',8),
            s.ReadReg(byte,'n',8),s.Cast(wide,byte,'zext'),s.WriteReg('total',wide),
            s.ReadReg(full,'total')),s.Exit(full)),))
        self.assertEqual(self.differential(p).status,0x12)
    def test_arithmetic_flags(self):
        # Pack all generic ALU flags into exit status; compare independent reference.
        for op,a,c in [('add',0x7f,1),('add',0xff,1),('sub',0,1),('sub',0x80,1),('xor',0xff,0xff)]:
            names=('zero','sign','parity')+(('carry' if op=='add' else 'borrow','overflow','aux') if op in ('add','sub') else ())
            flags=tuple((name,BOOL(i+1)) for i,name in enumerate(names))
            effects=[s.Alu(s.Value(0,8),op,s.Const(a,8),s.Const(c,8),flags)]
            result=C(0)
            for j,(_,flag) in enumerate(flags):
                v=V(20+j*2);r=V(21+j*2)
                effects.extend((s.Select(v,flag,C(1<<j),C(0)),s.Alu(r,'or',result,v)));result=r
            p=program((s.Block(K0,tuple(effects),s.Exit(result)),))
            with self.subTest(op=op,a=a,c=c):self.differential(p)

if __name__=='__main__':unittest.main()
