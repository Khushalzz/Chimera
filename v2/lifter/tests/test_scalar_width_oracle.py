"""Cross-backend finite scalar width and shift-count boundary oracle.

No guest binaries or host callbacks: the program is constructed from typed IR.
"""
import unittest
from chimera import dbt
from chimera.elf import Segment, PF_R, PF_W
from chimera.ir import schema as s
from chimera.ir.reference import ir_eval
import test_whole_ir_vector_aot as aot
from test_whole_ir_vector_aot import make, output_block

OUT=0x8000

def fixture():
    blocks=[]; expected=bytearray()
    def store(effects,v,value,width):
        addr=OUT+len(expected)
        expected.extend(value.to_bytes(width//8,'little'))
        effects.append(s.Store(s.Const(addr,64),v))
    for width in (32,64):
        effects=[]; mask=(1<<width)-1; sign=1<<(width-1)
        for a in (0,1,sign,mask):
            for raw in (0,1,width-1,width,width+1,2*width-1,mask):
                count=raw%width
                signed=a-(1<<width) if a&sign else a
                for op,want in (('shl',(a<<count)&mask),('lshr',a>>count),('ashr',(signed>>count)&mask)):
                    v=s.Value(len(effects)//2,width)
                    effects.append(s.Alu(v,op,s.Const(a,width),s.Const(raw,width)))
                    store(effects,v,want,width)
        key=len(blocks)+1
        blocks.append(s.Block(s.Key(key),tuple(effects),s.Goto(s.Key(key+1))))
    effects=[]
    for src,dst in ((8,16),(8,32),(8,64),(16,32),(16,64),(32,64)):
        sm=(1<<src)-1;dm=(1<<dst)-1;sg=1<<(src-1)
        for a in (0,sg-1,sg,sm):
            for kind,want in (('zext',a),('sext',(a-(1<<src) if a&sg else a)&dm)):
                v=s.Value(len(effects)//2,dst)
                effects.append(s.Cast(v,s.Const(a,src),kind))
                store(effects,v,want,dst)
            v=s.Value(len(effects)//2,src)
            effects.append(s.Cast(v,s.Const((dm^sm)|a,dst),'trunc'))
            store(effects,v,a,src)
    key=len(blocks)+1
    blocks.extend((s.Block(s.Key(key),tuple(effects),s.Goto(s.Key(key+1))),
                   output_block(key+1,OUT,len(expected),key+2),
                   s.Block(s.Key(key+2),(),s.Exit(s.Const(42,64)))))
    return make(blocks,segments=(Segment(OUT,b'',len(expected),PF_R|PF_W),)),bytes(expected)

class ScalarWidthOracle(unittest.TestCase):
    def test_reference_expected_bytes(self):
        p,want=fixture();r=ir_eval(p)
        self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(42,want,b'',None))

    def test_dbt_both_engines_and_native_c(self):
        p,want=fixture()
        available,reason=dbt.backend_status()
        if not available:self.skipTest(reason)
        for shared in (False,True):
            with self.subTest(shared=shared):
                r=dbt.execute(p,shared_engine=shared)
                self.assertEqual((r.status,r.stdout,r.stderr,r.fault),(42,want,b'',None))
        # Reuse the established compiler/ELF validation harness without
        # inheriting its unrelated vector test methods.
        from test_whole_ir_vector_aot import HOST
        harness=aot.TestVectorCExecution('test_x86_positive')
        harness.setUp()
        try:
            cc,emu=harness.setup_target(HOST)
            actual=harness.check_program(HOST,cc,emu,'scalar-width-oracle',p)
            self.assertEqual((actual.status,actual.stdout,actual.stderr),(42,want,b''))
        finally:
            harness.doCleanups()
