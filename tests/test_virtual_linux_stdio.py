import struct,unittest
from dataclasses import replace
from chimera.elf import Segment,PF_R,PF_W
from chimera.ir import schema as s
from chimera.ir.reference import evaluate
from chimera.c_lowerer import emit_c
from chimera.dbt import admit
from chimera.virtual_linux_stdio import MAX_WRITEV

C=lambda n:s.Const(n,64)
K=tuple(s.Key(0x4000+i) for i in range(4))
U64=(1<<64)-1
R=(s.RegDecl('rax'),s.RegDecl('saved'))

def model(service,args,segments=(),*,stack=None,effects=(),show=None):
    v=s.Value(0,64)
    blocks=[s.Block(K[0],effects,s.Syscall(service,tuple(map(C,args)),'rax',K[1]))]
    if show is None:
        blocks.append(s.Block(K[1],(s.ReadReg(v,'rax'),),s.Exit(v)))
    else:
        addr,count=show
        blocks.extend((s.Block(K[1],(s.ReadReg(v,'rax'),s.WriteReg('saved',v)),s.Syscall('write',(C(1),C(addr),C(count)),'rax',K[2])),
                       s.Block(K[2],(s.ReadReg(v,'saved'),),s.Exit(v))))
    return s.Program(R,(),(),segments,stack,K[0],tuple(blocks),linux_runtime=True)

def iov(*pairs):
    return b''.join(struct.pack('<QQ',*p) for p in pairs)

def poll_records(events=0,fd2=2,revents=0x1234):
    return b''.join(struct.pack('<iHH',fd,events,revents) for fd in (0,1,fd2))

class VirtualStdioIR(unittest.TestCase):
    def test_poll_and_atomic_errors(self):
        raw=poll_records()
        data=Segment(0x1000,raw,24,PF_R|PF_W)
        p=model('poll_stdio',(0x1000,3,0),(data,),show=(0x1000,24))
        self.assertEqual((evaluate(p).status,evaluate(p).stdout),(0,poll_records(revents=0)))
        with self.assertRaises(s.InvalidIR):s.validate(replace(p,linux_runtime=False))
        with self.assertRaises(ValueError):admit(p)
        admit(p,allow_linux_runtime=True)
        with self.assertRaises(s.InvalidIR):emit_c(p)
        for args,raw,status,flags in (
            ((0x1000,2,0),poll_records(),234,PF_R|PF_W),
            ((0x1000,3,1),poll_records(),234,PF_R|PF_W),
            ((0x1000,3,0),poll_records(events=1),234,PF_R|PF_W),
            ((0x1000,3,0),poll_records(fd2=8),234,PF_R|PF_W),
            ((0x1000,3,0),poll_records(),242,PF_R),
            ((0x1001,3,0),poll_records(),242,PF_R|PF_W),
        ):
            with self.subTest(args=args,flags=flags,raw=raw):
                p=model('poll_stdio',args,(Segment(0x1000,raw,24,flags),),show=(0x1000,24))
                out=evaluate(p)
                self.assertEqual((out.status,out.stdout,out.fault),(status,raw,None))

    def test_poll_output_only_stack_bytes(self):
        effects=[]
        for i in range(3):
            effects.extend((s.Store(C(0x8000+8*i),s.Const(i,32)),s.Store(C(0x8004+8*i),s.Const(0,16))))
        p=model('poll_stdio',(0x8000,3,0),stack=s.Stack(0x8000,4096),effects=tuple(effects),show=(0x8000,24))
        out=evaluate(p)
        self.assertEqual((out.status,out.stdout,out.fault),(0,poll_records(revents=0),None))
        bad=replace(p,blocks=(replace(p.blocks[0],effects=tuple(effects[:-1])),*p.blocks[1:]))
        self.assertEqual(evaluate(bad).status,125)
        self.assertIn('undefined synthetic stack read',evaluate(bad).fault)

    def test_open_and_ioctl_denial(self):
        for service,args,status in (
            ('open_denied',(U64,2,0),243),('open_denied',(0,0,0),243),
            ('ioctl_nontty',(1,0x5413,U64),231),('ioctl_nontty',(2,0x5413,0),231),
            ('ioctl_nontty',(8,0x5413,0),247),('ioctl_nontty',(0,0,0),234),
        ):
            out=evaluate(model(service,args))
            self.assertEqual((out.status,out.stdout,out.stderr,out.fault),(status,b'',b'',None))

    def test_writev_snapshots_overlap_and_atomicity(self):
        tab=iov((0x1000,8),(0x2000,3),(0x2000,3),(U64,0))
        segs=(Segment(0x1000,tab,len(tab),PF_R),Segment(0x2000,b'abc',3,PF_R))
        p=model('writev_stdio',(1,0x1000,4),segs)
        expected=tab[:8]+b'abcabc'
        out=evaluate(p)
        self.assertEqual((out.status,out.stdout,out.stderr,out.fault),(len(expected),expected,b'',None))
        self.assertEqual(out,evaluate(p))
        err=evaluate(model('writev_stdio',(2,0x1000,4),segs))
        self.assertEqual((err.status,err.stdout,err.stderr),(len(expected),b'',expected))
        budget=evaluate(p,output_limit=len(expected)-1)
        self.assertEqual((budget.status,budget.stdout,budget.stderr),(244,b'',b''))
        table=iov((0x2000,3),(U64,2))
        bad=model('writev_stdio',(1,0x1000,2),(Segment(0x1000,table,len(table),PF_R),segs[1]))
        self.assertEqual((evaluate(bad).status,evaluate(bad).stdout),(242,b''))
        for args,status in (((1,U64,0),0),((1,U64,17),234),((9,U64,17),247),((1,U64,1),242)):
            out=evaluate(model('writev_stdio',args))
            self.assertEqual((out.status,out.stdout,out.stderr),(status,b'',b''))

    def test_writev_bounds_and_endian(self):
        tabs=(iov((0x2000,MAX_WRITEV)),iov((0x2000,MAX_WRITEV+1)),
              struct.pack('>QQ',0x2000,1),iov(*((0x2000,1),)*16))
        payload=b'x'*MAX_WRITEV
        for table,expected,status in ((tabs[0],payload,0),(tabs[1],b'',234),(tabs[2],b'',234),(tabs[3],b'x'*16,16)):
            out=evaluate(model('writev_stdio',(1,0x1000,len(table)//16),
                               (Segment(0x1000,table,len(table),PF_R),Segment(0x2000,payload,len(payload),PF_R))))
            self.assertEqual((out.status,out.stdout,out.stderr),(status,expected,b''))
