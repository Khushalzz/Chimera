"""Tiny, fail-closed AOT lowering of a documented x86-64 ELF subset."""
from collections import deque
from dataclasses import dataclass
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from .elf import load_elf, PF_R

MASK = (1 << 64) - 1
REGS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp', *(f'r{i}' for i in range(8,16)))
R32 = ('eax','ebx','ecx','edx','esi','edi','ebp','esp', *(f'r{i}d' for i in range(8,16)))
REGMAP = {**{r:(r,64) for r in REGS}, **{r:(a,32) for r,a in zip(R32,REGS)}}

class Unsupported(ValueError):
    pass

@dataclass(frozen=True)
class Facts:
    defined: frozenset[str] = frozenset()
    zf: bool = False
    rax: int | None = None
    def join(self, other):
        return Facts(self.defined & other.defined, self.zf and other.zf,
                     self.rax if self.rax == other.rax else None)
    def put(self, dst, constant=None, zf=None):
        return Facts(self.defined | {dst}, self.zf if zf is None else zf,
                     constant if dst == 'rax' else self.rax)


def u64(value):
    return f'UINT64_C(0x{value & MASK:016x})'


def label(pc):
    return f'L_{pc:x}'


def decode(image, cap, pc):
    try:
        raw = image.read_exec(pc, 15)
        insn = next(cap.disasm(raw, pc, count=1), None)
    except (ValueError, TypeError) as exc:
        raise Unsupported(f'0x{pc:x}: instruction outside executable bytes') from exc
    if insn is None or insn.address != pc:
        raise Unsupported(f'0x{pc:x}: cannot decode instruction')
    if any(insn.prefix):
        raise Unsupported(f'0x{pc:x}: legacy instruction prefix unsupported')
    return insn


def lower(ins, facts):
    """Return (C statements, [(successor_pc, facts)], needs_write_shim)."""
    ops, mn = ins.operands, ins.mnemonic
    nxt = (ins.address + ins.size) & MASK
    def err(s):
        raise Unsupported(f'0x{ins.address:x} {mn} {ins.op_str}: {s}')
    def check(n):
        if len(ops) != n: err(f'expected {n} operands')
    def reg(op):
        if op.type != X86_OP_REG: err('expected register')
        name = ins.reg_name(op.reg)
        if name not in REGMAP: err(f'unsupported register {name}')
        canonical, width = REGMAP[name]
        if op.size * 8 != width: err('register width mismatch')
        return canonical, width
    def read(op, width):
        if op.type == X86_OP_IMM:
            val = op.imm & ((1 << width) - 1)
            return u64(val), val
        if op.type != X86_OP_REG: err('memory operands unsupported')
        r,w = reg(op)
        if w != width: err('mixed register widths')
        if r not in facts.defined: err(f'read of unmodeled or undefined guest register {r}')
        val = facts.rax if r == 'rax' else None
        if val is not None: val &= (1 << width) - 1
        return f'(uint{width}_t)r_{r}', val
    def target(op):
        if op.type != X86_OP_IMM: err('indirect control flow unsupported')
        return op.imm & MASK
    def go(pc, f, statements=()):
        return [*statements, f'goto {label(pc)};'], [(pc,f)], False
    if mn in ('mov','movabs'):
        check(2); dst,w = reg(ops[0]); expr,const = read(ops[1], w)
        return go(nxt, facts.put(dst,const), [f'r_{dst} = (uint{w}_t)({expr});'])
    if mn == 'lea':
        check(2); dst,w = reg(ops[0])
        if ops[1].type != X86_OP_MEM: err('LEA requires RIP-relative addressing')
        m = ops[1].mem
        if m.base != X86_REG_RIP or m.index or m.segment: err('only simple RIP-relative LEA supported')
        val = (nxt + m.disp) & ((1 << w) - 1)
        return go(nxt, facts.put(dst,val), [f'r_{dst} = {u64(val)};'])
    if mn in ('xor','add','sub','cmp'):
        check(2); dst,w = reg(ops[0])
        if mn == 'xor' and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            return go(nxt, facts.put(dst,0,True), [f'r_{dst} = UINT64_C(0);', 'zf = 1;'])
        a,av = read(ops[0],w); b,bv = read(ops[1],w)
        if mn == 'cmp':
            return go(nxt, Facts(facts.defined,True,facts.rax), [f'zf = ({a}) == ({b});'])
        sy = {'xor':'^','add':'+','sub':'-'}[mn]
        val = None
        if av is not None and bv is not None:
            val = {'xor':lambda:av^bv,'add':lambda:av+bv,'sub':lambda:av-bv}[mn]() & ((1 << w)-1)
        return go(nxt, facts.put(dst,val,True), [f'r_{dst} = (uint{w}_t)(({a}) {sy} ({b}));',f'zf = r_{dst} == UINT64_C(0);'])
    if mn == 'nop':
        check(0); return go(nxt, facts)
    if mn == 'jmp':
        check(1); return go(target(ops[0]), facts)
    if mn in ('je','jz','jne','jnz'):
        check(1)
        if not facts.zf: err('branch reads undefined/unmodeled ZF')
        dest = target(ops[0]); cond = 'zf' if mn in ('je','jz') else '!zf'
        return [f'if ({cond}) goto {label(dest)};', f'goto {label(nxt)};'], [(dest,facts),(nxt,facts)], False
    if mn == 'syscall':
        check(0)
        if 'rax' not in facts.defined or facts.rax not in (1,60): err('only statically resolved Linux x86-64 syscall write(1)/exit(60) supported')
        if 'rdi' not in facts.defined: err('undefined syscall argument RDI')
        if facts.rax == 60: return ['_exit((int)(r_rdi & UINT64_C(255)));'], [], False
        if not {'rsi','rdx'} <= facts.defined: err('undefined syscall write argument RSI/RDX')
        after = Facts((facts.defined | {'rax','rcx'}) - {'r11'},False,None)
        return ['r_rax = guest_write(r_rdi, r_rsi, r_rdx);', f'r_rcx = {u64(nxt)};',f'goto {label(nxt)};'], [(nxt,after)], True
    err('instruction unsupported')


def emit_c(image):
    cap = Cs(CS_ARCH_X86, CS_MODE_64); cap.detail = True
    facts_at = {image.entry: Facts()}; pending = deque([image.entry])
    insns, owners, bodies = {}, {}, {}
    has_write = False
    while pending:
        pc = pending.popleft()
        if pc not in insns:
            if len(insns) >= 100000: raise Unsupported('instruction limit exceeded')
            ins = decode(image,cap,pc)
            for a in range(pc,pc+ins.size):
                if a in owners and owners[a] != pc: raise Unsupported(f'0x{pc:x}: overlapping instruction decode')
                owners[a] = pc
            insns[pc] = ins
        body, edges, needs = lower(insns[pc],facts_at[pc]); bodies[pc] = body; has_write |= needs
        for dest, f in edges:
            old = facts_at.get(dest); new = f if old is None else old.join(f)
            if old != new: facts_at[dest] = new; pending.append(dest)
    lines = ['/* CHIMERA narrow x86-64 AOT output */','#include <stdint.h>','#include <stddef.h>','#include <unistd.h>','#include <errno.h>','#include <stdio.h>']
    if has_write:
        segs = [(i,s) for i,s in enumerate(image.segments) if s.flags & PF_R and s.memsz > 0]
        if sum(s.memsz for _,s in segs) > 4*1024*1024: raise Unsupported('readonly guest image exceeds 4 MiB fixture limit')
        for i,s in segs:
            lines.append(f'static const unsigned char guest_seg_{i}[{s.memsz}] = {{')
            for j in range(0,len(s.data),24): lines.append('  '+','.join(f'0x{b:02x}' for b in s.data[j:j+24])+',')
            if not s.data: lines.append('  0,')
            lines.append('};')
        lines += ['static uint64_t guest_write(uint64_t fd, uint64_t addr, uint64_t count) {',
                  '  if (fd != 1 && fd != 2) { fputs("CHIMERA: only stdout/stderr supported by write shim\\n", stderr); _exit(125); }',
                  '  if (count == 0) { ssize_t n = write((int)fd, NULL, 0); return n < 0 ? (uint64_t)(-(int64_t)errno) : (uint64_t)n; }',
                  '  const unsigned char *p = NULL;']
        for i,s in segs:
            base, length = u64(s.vaddr), u64(s.memsz)
            lines += [f'  if (addr >= {base} && (addr - {base}) < {length} && count <= {length} - (addr - {base}))',f'    p = guest_seg_{i} + (size_t)(addr - {base});']
        lines += ['  if (!p) { fputs("CHIMERA: write outside admitted guest data\\n", stderr); _exit(125); }',
                  '  ssize_t n = write((int)fd, p, (size_t)count);',
                  '  return n < 0 ? (uint64_t)(-(int64_t)errno) : (uint64_t)n;', '}']
    lines.append('int main(void) {')
    lines += [f'  uint64_t r_{r} = UINT64_C(0);' for r in REGS]
    lines.append('  int zf = 0;'); lines += [f'  (void)r_{r};' for r in REGS]
    lines += ['  (void)zf;',f'  goto {label(image.entry)};']
    for pc in sorted(bodies):
        lines.append(f'{label(pc)}: {{'); lines.extend('  '+x for x in bodies[pc]); lines.append('}')
    lines.append('}')
    return '\n'.join(lines)+'\n'


def lift_elf(path):
    return emit_c(load_elf(path))

translate = emit_c
