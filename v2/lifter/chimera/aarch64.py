"""Bounded little-endian A64 pure integer leaf-function lifter."""
import struct
from .ir import Reg,Imm,Instr,Program,validate
MAX_INSNS=256
REGISTERS=tuple(f'x{i}' for i in range(18))
class ArmLiftError(ValueError):pass
def lift_aarch64(code:bytes,*,argc:int=2,result_width:int=64)->Program:
    if type(code) is not bytes or not code or len(code)%4 or len(code)>MAX_INSNS*4:raise ArmLiftError('requires bounded aligned A64 function bytes')
    if type(argc) is not int or not 0<=argc<=8 or type(result_width) is not int or result_width not in (32,64):raise ArmLiftError('unsupported pure-function signature')
    instructions=[]
    for offset in range(0,len(code),4):
        word=struct.unpack_from('<I',code,offset)[0];w=64 if word>>31 else 32
        rd=word&31;rn=(word>>5)&31;rm=(word>>16)&31
        def err(message):raise ArmLiftError(f'0x{offset:x}: {message} (0x{word:08x})')
        def dst(n):
            if n>=18:err('nonvolatile/reserved/zero/SP destination unsupported')
            return REGISTERS[n]
        def reg(n,zero=False):
            if zero and n==31:return Imm(0,w)
            if n>=18:err('nonvolatile/reserved/zero/SP source unsupported')
            return Reg(REGISTERS[n],w)
        def emit(name,*args):instructions.append(Instr(dst(rd),w,name,tuple(args)))
        if word==0xd65f03c0:
            if offset+4!=len(code):err('trailing bytes after return')
            p=Program(REGISTERS,REGISTERS[:argc],tuple(instructions),Reg('x0',result_width));validate(p);return p
        if word&0x3fe0fc00==0x0b000000:
            emit('sub' if word&(1<<30) else 'add',reg(rn,True),reg(rm,True));continue
        if word&0x3f800000==0x11000000:
            imm=(word>>10)&0xfff
            if word&(1<<22):imm<<=12
            emit('sub' if word&(1<<30) else 'add',reg(rn),Imm(imm,w));continue
        if word&0x1fe0fc00==0x0a000000:
            opc=(word>>29)&3
            if opc==3:err('flag-setting logical unsupported')
            if opc==1 and rn==31:emit('mov',reg(rm,True))
            else:emit(('and','or','xor')[opc],reg(rn,True),reg(rm,True))
            continue
        if word&0x7f800000==0x52800000:
            hw=(word>>21)&3
            if w==32 and hw>1:err('invalid 32-bit MOVZ shift')
            emit('mov',Imm(((word>>5)&0xffff)<<(16*hw),w));continue
        err('unsupported A64 instruction')
    raise ArmLiftError('missing final ret x30')
