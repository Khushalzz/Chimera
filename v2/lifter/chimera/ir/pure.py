"""Typed straight-line bitvector IR for bounded pure integer functions.

Register slots hold 64 bits. Reads select low 32 or all 64 bits; each 32-bit
write zero-extends. Arithmetic wraps, shifts mask counts. No memory, flag
observations, branches or I/O. The only observable output is Program.result.
Frontends must enforce source ISA legality and calling conventions.
"""
from __future__ import annotations
from collections.abc import Sequence
from dataclasses import dataclass
import re
WIDTHS=(32,64)
MAX_REGISTERS=128
MAX_INSTRUCTIONS=4096
_NAME=re.compile(r'[A-Za-z][A-Za-z0-9_]{0,31}\Z')
OP_ARITY={'mov':1,'not':1,'neg':1,'add':2,'sub':2,'mul':2,'and':2,'or':2,'xor':2,'shl':2,'lshr':2,'ashr':2}
class IRValidationError(ValueError):pass
@dataclass(frozen=True,slots=True)
class Reg:
    name:str
    width:int=64
@dataclass(frozen=True,slots=True)
class Imm:
    value:int
    width:int=64
Operand=Reg|Imm
@dataclass(frozen=True,slots=True)
class Instr:
    dst:str
    width:int
    op:str
    args:tuple[Operand,...]
@dataclass(frozen=True,slots=True)
class Program:
    registers:tuple[str,...]
    inputs:tuple[str,...]
    instructions:tuple[Instr,...]
    result:Reg
def mask(w):return (1<<w)-1
def valid_name(n):return type(n) is str and _NAME.fullmatch(n) is not None
def valid_width(w):return type(w) is int and w in WIDTHS
def validate(p:Program)->None:
    if type(p) is not Program:raise IRValidationError('expected Program')
    if type(p.registers) is not tuple or not 1<=len(p.registers)<=MAX_REGISTERS or not all(valid_name(r) for r in p.registers):raise IRValidationError('invalid register declarations')
    registers=set(p.registers)
    if len(registers)!=len(p.registers):raise IRValidationError('duplicate register declaration')
    if type(p.inputs) is not tuple or not all(valid_name(r) and r in registers for r in p.inputs):raise IRValidationError('invalid input declaration')
    defined=set(p.inputs)
    if len(defined)!=len(p.inputs):raise IRValidationError('duplicate input declaration')
    if len(p.inputs)>8:raise IRValidationError('at most eight input slots')
    if type(p.instructions) is not tuple or len(p.instructions)>MAX_INSTRUCTIONS:raise IRValidationError('invalid instruction count/type')
    def check_operand(o,w,where):
        if type(o) not in (Reg,Imm) or not valid_width(o.width) or o.width!=w:raise IRValidationError(f'{where}: invalid operand or mixed width')
        if type(o) is Reg:
            if not valid_name(o.name) or o.name not in registers:raise IRValidationError(f'{where}: undeclared register')
            if o.name not in defined:raise IRValidationError(f'{where}: read before definition: {o.name}')
        elif type(o.value) is not int or not -(1<<w)<=o.value<=mask(w):raise IRValidationError(f'{where}: invalid immediate')
    for i,ins in enumerate(p.instructions):
        where=f'instruction {i}'
        if type(ins) is not Instr or not valid_name(ins.dst) or ins.dst not in registers:raise IRValidationError(f'{where}: invalid destination')
        if not valid_width(ins.width) or type(ins.op) is not str or ins.op not in OP_ARITY:raise IRValidationError(f'{where}: unsupported width or op')
        if type(ins.args) is not tuple or len(ins.args)!=OP_ARITY[ins.op]:raise IRValidationError(f'{where}: operand arity mismatch')
        for arg in ins.args:check_operand(arg,ins.width,where)
        defined.add(ins.dst)
    if type(p.result) is not Reg:raise IRValidationError('result must be a register read')
    check_operand(p.result,p.result.width,'result')
def _read(o,state):return (state[o.name] if type(o) is Reg else o.value)&mask(o.width)
def _compute(op,w,args):
    a=args[0]
    if op=='mov':v=a
    elif op=='not':v=~a
    elif op=='neg':v=-a
    else:
        b=args[1]
        if op=='add':v=a+b
        elif op=='sub':v=a-b
        elif op=='mul':v=a*b
        elif op=='and':v=a&b
        elif op=='or':v=a|b
        elif op=='xor':v=a^b
        elif op=='shl':v=a<<(b&(w-1))
        elif op=='lshr':v=a>>(b&(w-1))
        elif op=='ashr':v=(a-(1<<w) if a&(1<<(w-1)) else a)>>(b&(w-1))
        else:raise AssertionError('invalid op')
    return v&mask(w)
def evaluate_state(p:Program,inputs:Sequence[int])->dict[str,int]:
    validate(p)
    if not isinstance(inputs,Sequence) or isinstance(inputs,(str,bytes,bytearray)) or len(inputs)!=len(p.inputs) or any(type(x) is not int for x in inputs):raise IRValidationError('input count/type mismatch')
    state={n:v&mask(64) for n,v in zip(p.inputs,inputs)}
    for ins in p.instructions:state[ins.dst]=_compute(ins.op,ins.width,tuple(_read(a,state) for a in ins.args))
    return state
def evaluate(p:Program,inputs:Sequence[int])->int:return _read(p.result,evaluate_state(p,inputs))
