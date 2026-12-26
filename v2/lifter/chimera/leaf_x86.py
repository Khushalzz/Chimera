"""Bounded SysV x86-64 register-only leaf-function lifter."""
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_REG,X86_OP_IMM
from .ir import Reg,Imm,Instr,Program,validate
ARG_REGS=('rdi','rsi','rdx','rcx','r8','r9')
REGS=('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11')
R32=('eax','ecx','edx','esi','edi','r8d','r9d','r10d','r11d')
ALIASES={**{r:(r,64) for r in REGS},**{a:(r,32) for a,r in zip(R32,REGS)}}
class LeafUnsupported(ValueError):pass
def lift_x86(code:bytes,argc:int=2,result_width:int=64)->Program:
    if type(code) is not bytes or not 1<=len(code)<=256:raise LeafUnsupported('requires bounded nonempty bytes')
    if type(argc) is not int or not 0<=argc<=6 or type(result_width) is not int or result_width not in (32,64):raise LeafUnsupported('unsupported pure-function signature')
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];pos=0;ended=False
    for index,ins in enumerate(md.disasm(code,0)):
        def fail(msg):raise LeafUnsupported(f'0x{ins.address:x} {ins.mnemonic}: {msg}')
        if index>=64 or ins.address!=pos or not ins.size:fail('instruction limit or noncontiguous decode')
        pos+=ins.size
        if any(ins.prefix):fail('legacy prefix unsupported')
        mn,ops=ins.mnemonic,ins.operands
        def reg(op):
            if op.type!=X86_OP_REG:fail('expected volatile register')
            pair=ALIASES.get(ins.reg_name(op.reg))
            if pair is None or op.size*8!=pair[1]:fail('unsupported register or width')
            return pair
        def source(op,w):
            if op.type==X86_OP_REG:
                r,rw=reg(op)
                if rw!=w:fail('mixed widths')
                return Reg(r,w)
            if op.type==X86_OP_IMM:
                n,off=ins.imm_size,ins.imm_offset
                if n not in (1,4,8) or not 0<=off<=ins.size-n or n*8>w:fail('unsupported immediate encoding')
                return Imm(int.from_bytes(ins.bytes[off:off+n],'little',signed=True)&((1<<w)-1),w)
            fail('memory or other operand unsupported')
        if mn=='ret':
            if ops or bytes(ins.bytes)!=b'\xc3' or pos!=len(code):fail('must end at plain RET with no trailing bytes')
            ended=True;break
        if mn in ('mov','movabs','add','sub','and','or','xor'):
            if len(ops)!=2:fail('expected two operands')
            d,w=reg(ops[0]);b=source(ops[1],w)
            if mn in ('mov','movabs'):out.append(Instr(d,w,'mov',(b,)))
            elif mn in ('xor','sub') and b==Reg(d,w):out.append(Instr(d,w,'mov',(Imm(0,w),)))
            else:out.append(Instr(d,w,mn,(Reg(d,w),b)))
        elif mn in ('not','neg'):
            if len(ops)!=1:fail('expected one operand')
            d,w=reg(ops[0]);out.append(Instr(d,w,mn,(Reg(d,w),)))
        elif mn in ('shl','sal','shr','sar'):
            if len(ops)!=2 or ops[1].type!=X86_OP_IMM:fail('only immediate shift counts')
            d,w=reg(ops[0]);count=ops[1].imm&(w-1)
            op={'shl':'shl','sal':'shl','shr':'lshr','sar':'ashr'}[mn]
            out.append(Instr(d,w,op,(Reg(d,w),Imm(count,w))))
        else:fail('not a supported pure register operation')
    if not ended or pos!=len(code):raise LeafUnsupported('incomplete decode or missing terminal RET')
    p=Program(REGS,ARG_REGS[:argc],tuple(out),Reg('rax',result_width));validate(p);return p
