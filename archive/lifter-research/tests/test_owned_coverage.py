"""Coverage report schema and control-flow tests; no unknown binaries executed."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from chimera.ir import schema as ir
from scripts import profile_owned as pc

K0,K1=ir.Key(0x1000),ir.Key(0x1004)
C=lambda x:ir.Const(x,64)
V=lambda x:ir.Value(x,64)

def fixture_program():
    return ir.Program((ir.RegDecl('r'),),(),(),(),None,K0,(
        ir.Block(K0,(ir.Alu(V(0),'add',C(40),C(2)),ir.WriteReg('r',V(0))),ir.Goto(K1)),
        ir.Block(K1,(ir.ReadReg(V(0),'r'),),ir.Exit(V(0))),
    ))
def fake_build(spec,work):
    p=Path(work)/'owned-fixture.elf';p.write_bytes(b'owned synthetic placeholder');return p

class SummaryTests(unittest.TestCase):
    def test_static_and_hot_schema(self):
        p=fixture_program();summary=pc.static_summary(p)
        self.assertEqual(summary,{'blocks':2,'unique_guest_pcs':2,'context_blocks':0,
            'max_context_depth':0,'effects':{'Alu':1,'ReadReg':1,'WriteReg':1},
            'alu_ops':{'add':1},'memory_width_bytes':{},'terminators':{'Exit':1,'Goto':1},
            'segment_bytes':0,'stack_bytes':0})
        hot=pc.hot_summary(p,((K1.pc,2),(K0.pc,2)))
        self.assertEqual([row['guest_pc'] for row in hot],['0x1000','0x1004'])
        self.assertEqual(hot[0]['static_effects_across_contexts'],{'Alu':1,'WriteReg':1})
    def test_deduplicated_fixture_order_and_scope(self):
        with patch.object(pc,'profile_owned',side_effect=lambda spec:{'fixture':spec.name}) as profile:
            report=pc.make_report(('x86-loop','arm-loop','x86-loop'))
        self.assertEqual(report['schema_version'],1)
        self.assertEqual([r['fixture'] for r in report['results']],['x86-loop','arm-loop'])
        self.assertEqual(profile.call_count,2)
    def test_untrusted_spec_rejected(self):
        spec=pc.Fixture('x86-loop','x86_64','asm','arbitrary.S',0,b'')
        with self.assertRaises(ValueError):pc.profile_owned(spec)
        with self.assertRaises(SystemExit):pc.main(['--fixture','x86-loop'])
        with self.assertRaises(SystemExit):pc.main(['--trust-owned-fixtures','--fixture','/tmp/anything'])

class FailureTests(unittest.TestCase):
    def test_missing_tool_does_not_lift(self):
        with patch.object(pc,'build_owned',side_effect=pc.MissingTool('assembler missing')),patch.object(pc,'lift_image') as lift:
            result=pc.profile_owned(pc.FIXTURES['x86-loop'])
        self.assertEqual((result['verdict'],result['phase']),('unavailable','build'))
        self.assertIsNone(result['exact_parity']);lift.assert_not_called()
    def test_rejection_never_executes(self):
        for name,verdict in [('x86-loop','rejected'),('x86-reject','expected_rejection')]:
            with self.subTest(name=name),patch.object(pc,'build_owned',side_effect=fake_build),\
                 patch.object(pc,'load_supported_elf',return_value=SimpleNamespace(machine=62)),\
                 patch.object(pc,'lift_image',side_effect=ValueError('unsupported own fixture opcode')),\
                 patch.object(pc,'ir_eval') as ref,patch.object(pc.dbt,'execute') as execute,\
                 patch.object(pc,'native_owned') as native:
                result=pc.profile_owned(pc.FIXTURES[name])
            self.assertEqual((result['verdict'],result['phase']),(verdict,'lift'))
            self.assertIn('unsupported',result['reason'])
            self.assertIsNotNone(result['lift_seconds']);ref.assert_not_called();execute.assert_not_called();native.assert_not_called()
    def test_unexpected_admission_still_never_executes(self):
        with patch.object(pc,'build_owned',side_effect=fake_build),\
             patch.object(pc,'load_supported_elf',return_value=SimpleNamespace(machine=62)),\
             patch.object(pc,'lift_image',return_value=fixture_program()),\
             patch.object(pc,'ir_eval') as ref,patch.object(pc.dbt,'execute') as execute,\
             patch.object(pc,'native_owned') as native:
            result=pc.profile_owned(pc.FIXTURES['x86-reject'])
        self.assertEqual(result['verdict'],'unexpected_admission')
        ref.assert_not_called();execute.assert_not_called();native.assert_not_called()
    def test_success_and_mismatch_schema(self):
        ref=SimpleNamespace(status=42,stdout=b'',stderr=b'',fault=None)
        jit=SimpleNamespace(status=42,stdout=b'',stderr=b'',fault=None,steps=4,
            compiled_blocks=2,memory_reads=0,memory_writes=0,hot_counts=((K0.pc,1),(K1.pc,1)))
        for native_status,verdict,parity in [(42,'verified',True),(41,'mismatch',False)]:
            with self.subTest(native_status=native_status),patch.object(pc,'build_owned',side_effect=fake_build),\
                 patch.object(pc,'load_supported_elf',return_value=SimpleNamespace(machine=62)),\
                 patch.object(pc,'lift_image',return_value=fixture_program()),\
                 patch.object(pc,'ir_eval',return_value=ref),patch.object(pc.dbt,'execute',return_value=jit),\
                 patch.object(pc,'native_owned',return_value=('native-original',(native_status,b'',b''))):
                result=pc.profile_owned(pc.FIXTURES['x86-loop'])
            self.assertEqual(set(result),set(pc.blank_record(pc.FIXTURES['x86-loop'])))
            self.assertEqual((result['verdict'],result['exact_parity']),(verdict,parity))
            self.assertIsNotNone(result['lift_seconds']);self.assertIsNotNone(result['jit_seconds'])
            self.assertEqual(result['dbt']['compiled_blocks'],2)
            self.assertEqual(result['dbt']['block_visits'],2)

if __name__=='__main__':unittest.main()
