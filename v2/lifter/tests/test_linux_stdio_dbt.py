import struct,unittest
from chimera.elf import Segment,PF_R,PF_W
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.dbt import execute,admit,backend_status,DBTUnsupported

C=lambda n:s.Const(n,64)
K=tuple(s.Key(0x5000+i) for i in range(3))
U64=(1<<64)-1
R=(s.RegDecl('rax'),s.RegDecl('saved'))

def model(service,args,segments=(),*,stack=None,effects=(),show=None):
    v=s.Value(0,64)
    blocks=[s.Block(K[0],effects,s.Syscall(service,tuple(map(C,args)),'rax',K[1]))]
    if show is None:blocks.append(s.Block(K[1],(s.ReadReg(v,'rax'),),s.Exit(v)))
    else:
        addr,count=show
        blocks.extend((s.Block(K[1],(s.ReadReg(v,'rax'),s.WriteReg('saved',v)),s.Syscall('write',(C(1),C(addr),C(count)),'rax',K[2])),
                       s.Block(K[2],(s.ReadReg(v,'saved'),),s.Exit(v))))
    return s.Program(R,(),(),segments,stack,K[0],tuple(blocks),linux_runtime=True)

def iov(*pairs):return b''.join(struct.pack('<QQ',*p) for p in pairs)
def records(revents=0):return b''.join(struct.pack('<iHH',fd,0,revents) for fd in (0,1,2))

class LinuxStdioDBT(unittest.TestCase):
    def same(self,p,*,limit=4*1024*1024):
        expected=evaluate(p,output_limit=limit)
        if not backend_status()[0]:self.skipTest('optional LLVM backend unavailable')
        for shared in (False,True):
            with self.subTest(shared=shared):
                out=execute(p,output_limit=limit,allow_linux_runtime=True,shared_engine=shared)
                self.assertEqual((out.status,out.stdout,out.stderr,out.steps,out.fault),
                                 (expected.status,expected.stdout,expected.stderr,expected.steps,expected.fault))
        return expected

    def test_poll_stack_output_definedness_and_fault(self):
        ops=[]
        for i in range(3):
            ops.extend((s.Store(C(0x8000+8*i),s.Const(i,32)),s.Store(C(0x8004+8*i),s.Const(0,16))))
        p=model('poll_stdio',(0x8000,3,0),stack=s.Stack(0x8000,4096),effects=tuple(ops),show=(0x8000,24))
        with self.assertRaises(DBTUnsupported):admit(p)
        out=self.same(p)
        self.assertEqual((out.status,out.stdout),(0,records()))
        bad=model('poll_stdio',(0x8000,3,0),stack=s.Stack(0x8000,4096),effects=tuple(ops[:-1]))
        self.assertEqual(self.same(bad).fault,'undefined synthetic stack read')
        for args,status,flags in (((0x1000,2,0),234,PF_R|PF_W),((0x1000,3,0),242,PF_R)):
            raw=records(0x1234)
            out=self.same(model('poll_stdio',args,(Segment(0x1000,raw,len(raw),flags),),show=(0x1000,24)))
            self.assertEqual((out.status,out.stdout),(status,raw))

    def test_writev_overlap_and_budget(self):
        tab=iov((0x1000,8),(0x2000,3),(0x2000,3),(U64,0))
        segments=(Segment(0x1000,tab,len(tab),PF_R),Segment(0x2000,b'abc',3,PF_R))
        p=model('writev_stdio',(1,0x1000,4),segments)
        expected=tab[:8]+b'abcabc'
        out=self.same(p)
        self.assertEqual((out.status,out.stdout),(len(expected),expected))
        out=self.same(p,limit=len(expected)-1)
        self.assertEqual((out.status,out.stdout),(244,b''))
        err=self.same(model('writev_stdio',(2,0x1000,4),segments))
        self.assertEqual((err.stdout,err.stderr),(b'',expected))

    def test_late_bad_vector_and_error_precedence(self):
        for table,status,diagnostic in (
            (iov((0x2000,3),(U64,2)),242,None),
            (iov((0x8000,1),(U64,2)),242,None),
            (iov((0x8000,1),(0x2000,3)),125,'undefined synthetic stack read'),
        ):
            p=model('writev_stdio',(1,0x1000,2),(Segment(0x1000,table,len(table),PF_R),Segment(0x2000,b'abc',3,PF_R)),stack=s.Stack(0x8000,4096))
            out=self.same(p)
            self.assertEqual((out.status,out.stdout,out.fault),(status,b'',diagnostic))
        for args,status in (((9,U64,17),247),((1,U64,17),234),((1,U64,1),242),((1,U64,0),0)):
            out=self.same(model('writev_stdio',args))
            self.assertEqual((out.status,out.stdout),(status,b''))

    def test_denials_never_read_arg_pointer(self):
        for service,args,status in (
            ('open_denied',(U64,2,0),243),
            ('ioctl_nontty',(1,0x5413,U64),231),
            ('ioctl_nontty',(9,0,U64),247),
            ('ioctl_nontty',(0,0,U64),234),
        ):
            out=self.same(model(service,args))
            self.assertEqual((out.status,out.stdout,out.stderr,out.fault),(status,b'',b'',None))
