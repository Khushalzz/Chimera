"""Tiny, fail-closed AOT lowering of a documented x86-64 ELF subset."""
from collections import deque
from dataclasses import dataclass
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from .elf import load_elf, PF_R, PF_W
from .memory import STACK_TOP, STACK_SIZE

STACK_LO = STACK_TOP - STACK_SIZE
MAX_CALL_DEPTH = 8
MAX_CONTEXTS = 100000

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


def label(pc, returns=()):
    return f'L_{pc:x}' + ''.join(f'_r{r:x}' for r in returns)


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


def lower(ins, facts, returns=()):
    """Return (C statements, [(successor_pc, return_context, facts)], needs_write_shim)."""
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
    def addr(op):
        if op.type != X86_OP_MEM: err('expected memory operand')
        m = op.mem
        if m.segment or m.scale not in (1, 2, 4, 8): err('unsupported address mode')
        terms = [u64(m.disp)]
        if m.base == X86_REG_RIP:
            terms.append(u64(nxt))
        elif m.base:
            r = ins.reg_name(m.base)
            if r not in REGS or r not in facts.defined: err('undefined or unsupported address base')
            terms.append(f'r_{r}')
        if m.index:
            r = ins.reg_name(m.index)
            if r not in REGS or r not in facts.defined: err('undefined or unsupported address index')
            terms.append(f'(r_{r} * UINT64_C({m.scale}))')
        return '(' + ' + '.join(terms) + ')'
    def target(op):
        if op.type != X86_OP_IMM: err('indirect control flow unsupported')
        return op.imm & MASK
    def go(pc, f, statements=()):
        return [*statements, f'goto {label(pc, returns)};'], [(pc,returns,f)], False
    if mn == 'push':
        check(1)
        if 'rsp' not in facts.defined: err('undefined guest RSP')
        op = ops[0]
        if op.type == X86_OP_IMM:
            size = ins.imm_size
            if size not in (1, 4): err('unsupported push immediate')
            expr = u64(int.from_bytes(ins.bytes[ins.imm_offset:ins.imm_offset+size], 'little', signed=True))
        else:
            expr, _ = read(op, 64)
        body, edges, _ = go(nxt, facts, [f'guest_push64(&r_rsp, {expr}, {u64(ins.address)});'])
        return body, edges, True
    if mn == 'pop':
        check(1)
        if 'rsp' not in facts.defined: err('undefined guest RSP')
        dst, w = reg(ops[0])
        if w != 64: err('only 64-bit pop supported')
        body, edges, _ = go(nxt, facts.put(dst), [f'uint64_t popped = guest_pop64(&r_rsp, {u64(ins.address)});', f'r_{dst} = popped;'])
        return body, edges, True
    if mn in ('mov','movabs'):
        check(2)
        if ops[0].type == X86_OP_MEM:
            width=ops[0].size
            if width not in (1,2,4,8): err('unsupported store width')
            expr,_=read(ops[1],width*8)
            statements,edges,_=go(nxt,facts,[f'guest_store({addr(ops[0])}, {width}, {expr}, {u64(ins.address)});'])
            return statements,edges,True
        dst,w = reg(ops[0])
        if ops[1].type == X86_OP_MEM:
            if ops[1].size * 8 != w: err('memory load width mismatch')
            statements,edges,_=go(nxt,facts.put(dst),[f'r_{dst} = (uint{w}_t)guest_load({addr(ops[1])}, {w//8}, {u64(ins.address)});'])
            return statements,edges,True
        expr,const = read(ops[1], w)
        return go(nxt, facts.put(dst,const), [f'r_{dst} = (uint{w}_t)({expr});'])
    if mn == 'lea':
        check(2); dst,w = reg(ops[0])
        expr=addr(ops[1]); m=ops[1].mem
        val = (nxt + m.disp) & ((1 << w)-1) if m.base==X86_REG_RIP and not m.index else None
        return go(nxt,facts.put(dst,val),[f'r_{dst} = (uint{w}_t)({expr});'])
    if mn in ('xor','add','sub','cmp','test','and','or'):
        check(2); dst,w = reg(ops[0])
        if mn == 'xor' and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            return go(nxt, facts.put(dst,0,True), [f'r_{dst} = UINT64_C(0);', 'zf = 1;'])
        a,av = read(ops[0],w); b,bv = read(ops[1],w)
        if mn == 'cmp':
            return go(nxt, Facts(facts.defined,True,facts.rax), [f'zf = ({a}) == ({b});'])
        if mn == 'test':
            return go(nxt, Facts(facts.defined,True,facts.rax), [f'zf = (({a}) & ({b})) == UINT64_C(0);'])
        sy = {'xor':'^','add':'+','sub':'-','and':'&','or':'|'}[mn]
        val = None
        if av is not None and bv is not None:
            val = {'xor':lambda:av^bv,'add':lambda:av+bv,'sub':lambda:av-bv,'and':lambda:av&bv,'or':lambda:av|bv}[mn]() & ((1 << w)-1)
        return go(nxt, facts.put(dst,val,True), [f'r_{dst} = (uint{w}_t)(({a}) {sy} ({b}));',f'zf = r_{dst} == UINT64_C(0);'])
    if mn == 'nop':
        check(0); return go(nxt, facts)
    if mn == 'call':
        check(1); dest = target(ops[0])
        if bytes(ins.bytes[:1]) != b'\xe8' or ins.size != 5: err('only near rel32 call supported')
        if 'rsp' not in facts.defined: err('undefined guest RSP')
        if len(returns) >= MAX_CALL_DEPTH: err('static call depth exceeds limit (recursive calls unsupported)')
        context = returns + (nxt,)
        return [f'guest_push64(&r_rsp, {u64(nxt)}, {u64(ins.address)});',
                f'goto {label(dest, context)};'], [(dest, context, facts)], True
    if mn == 'ret':
        check(0)
        if bytes(ins.bytes) != b'\xc3': err('only plain near return supported')
        if not returns: err('return without a statically approved continuation')
        if 'rsp' not in facts.defined: err('undefined guest RSP')
        dest, context = returns[-1], returns[:-1]
        return [f'if (guest_peek64(r_rsp, {u64(ins.address)}) != {u64(dest)}) {{ fputs("CHIMERA: return continuation mismatch\\n", stderr); _exit(125); }}',
                'r_rsp += UINT64_C(8);', f'goto {label(dest, context)};'], [(dest, context, facts)], True
    if mn == 'jmp':
        check(1); return go(target(ops[0]), facts)
    if mn in ('je','jz','jne','jnz'):
        check(1)
        if not facts.zf: err('branch reads undefined/unmodeled ZF')
        dest = target(ops[0]); cond = 'zf' if mn in ('je','jz') else '!zf'
        return [f'if ({cond}) goto {label(dest, returns)};', f'goto {label(nxt, returns)};'], [(dest,returns,facts),(nxt,returns,facts)], False
    if mn == 'syscall':
        check(0)
        if 'rax' not in facts.defined or facts.rax not in (1,60): err('only statically resolved Linux x86-64 syscall write(1)/exit(60) supported')
        if 'rdi' not in facts.defined: err('undefined syscall argument RDI')
        if facts.rax == 60: return ['_exit((int)(r_rdi & UINT64_C(255)));'], [], False
        if not {'rsi','rdx'} <= facts.defined: err('undefined syscall write argument RSI/RDX')
        after = Facts((facts.defined | {'rax','rcx'}) - {'r11'},False,None)
        return ['r_rax = guest_write(r_rdi, r_rsi, r_rdx);', f'r_rcx = {u64(nxt)};',f'goto {label(nxt, returns)};'], [(nxt,returns,after)], True
    err('instruction unsupported')


def emit_c(image):
    cap = Cs(CS_ARCH_X86, CS_MODE_64); cap.detail = True
    if any(s.vaddr < STACK_TOP and STACK_LO < s.vaddr+s.memsz for s in image.segments):
        raise Unsupported('ELF overlaps synthetic stack')
    entry = (image.entry, ())
    facts_at = {entry: Facts(frozenset({'rsp'}))}; pending = deque([entry]); queued = {entry}
    insns, owners, bodies = {}, {}, {}
    has_write = False
    while pending:
        node = pending.popleft(); queued.remove(node)
        pc, returns = node
        if pc not in insns:
            if len(insns) >= 100000: raise Unsupported('instruction limit exceeded')
            ins = decode(image,cap,pc)
            for a in range(pc,pc+ins.size):
                if a in owners and owners[a] != pc: raise Unsupported(f'0x{pc:x}: overlapping instruction decode')
                owners[a] = pc
            insns[pc] = ins
        body, edges, needs = lower(insns[pc],facts_at[node],returns); bodies[node] = body; has_write |= needs
        for dest, context, f in edges:
            key = (dest, context)
            old = facts_at.get(key); new = f if old is None else old.join(f)
            if old is None and len(facts_at) >= MAX_CONTEXTS: raise Unsupported('static context limit exceeded')
            if old != new:
                facts_at[key] = new
                if key not in queued: pending.append(key); queued.add(key)
    lines = ['/* CHIMERA narrow x86-64 AOT output */','#include <stdint.h>','#include <stddef.h>','#include <unistd.h>','#include <errno.h>','#include <stdio.h>']
    if has_write:
        segs = [(i,s) for i,s in enumerate(image.segments) if s.memsz > 0 and s.flags & (PF_R|PF_W)]
        if sum(s.memsz for _,s in segs)+STACK_SIZE > 4*1024*1024: raise Unsupported('guest image exceeds 4 MiB emitter limit')
        for i,s in segs:
            lines.append(f'static unsigned char guest_seg_{i}[{s.memsz}] = {{')
            for j in range(0,len(s.data),24): lines.append('  '+','.join(f'0x{b:02x}' for b in s.data[j:j+24])+',')
            if not s.data: lines.append('  0,')
            lines.append('};')
        lines += [f'#define STACK_LO {u64(STACK_LO)}', f'#define STACK_HI {u64(STACK_TOP)}',
                  f'static unsigned char stack_bytes[{STACK_SIZE}], stack_defined[{STACK_SIZE}];',
                  'static unsigned char *guest_ptr(uint64_t addr, uint64_t count, unsigned permission, uint64_t pc) {',
                  '  if (count == 0) return NULL;',
                  '  if (addr >= STACK_LO && addr < STACK_HI && count <= STACK_HI-addr) {',
                  '    size_t pos = (size_t)(addr - STACK_LO);',
                  '    for (size_t i=0; i<(size_t)count; i++) {',
                  '      if (permission == 4u && !stack_defined[pos+i]) { fputs("CHIMERA: undefined synthetic stack read\\n", stderr); _exit(125); }',
                  '      if (permission == 2u) stack_defined[pos+i] = 1;',
                  '    } return stack_bytes + pos;',
                  '  }']
        for i,seg in segs:
            base,length=u64(seg.vaddr),u64(seg.memsz)
            lines.append(f'  if (({seg.flags}u & permission) && addr >= {base} && (addr - {base}) < {length} && count <= {length} - (addr - {base})) return guest_seg_{i} + (size_t)(addr - {base});')
        lines += ['  fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx, VA 0x%llx, size %llu\\n", (unsigned long long)pc, (unsigned long long)addr, (unsigned long long)count);',
                  '  _exit(125);', '}',
                  'static uint64_t guest_load(uint64_t addr, unsigned width, uint64_t pc) {',
                  '  unsigned char *p=guest_ptr(addr,width,4u,pc); uint64_t v=0;',
                  '  for (unsigned i=0;i<width;i++) v|=(uint64_t)p[i]<<(8*i); return v;', '}',
                  'static void guest_store(uint64_t addr, unsigned width, uint64_t value, uint64_t pc) {',
                  '  unsigned char *p=guest_ptr(addr,width,2u,pc);',
                  '  for (unsigned i=0;i<width;i++) p[i]=(unsigned char)(value>>(8*i));', '}',
                  'static void guest_stack_fault(uint64_t pc) { fprintf(stderr,"CHIMERA: synthetic stack bounds fault at PC 0x%llx\\n",(unsigned long long)pc); _exit(125); }',
                  'static void guest_push64(uint64_t *rsp, uint64_t v, uint64_t pc) {',
                  '  if (*rsp < STACK_LO+8 || *rsp > STACK_HI) guest_stack_fault(pc);',
                  '  uint64_t next=*rsp-8; guest_store(next,8,v,pc); *rsp=next; }',
                  'static uint64_t guest_peek64(uint64_t rsp, uint64_t pc) {',
                  '  if (rsp < STACK_LO || rsp > STACK_HI-8) guest_stack_fault(pc); return guest_load(rsp,8,pc); }',
                  'static uint64_t guest_pop64(uint64_t *rsp, uint64_t pc) {',
                  '  uint64_t v=guest_peek64(*rsp,pc); *rsp+=8; return v; }',
                  'static uint64_t guest_write(uint64_t fd,uint64_t addr,uint64_t count) {',
                  '  if (fd != 1 && fd != 2) { fputs("CHIMERA: only stdout/stderr supported by write shim\\n", stderr); _exit(125); }',
                  '  unsigned char *p=guest_ptr(addr,count,4u,0);',
                  '  ssize_t n=write((int)fd,p,(size_t)count);',
                  '  return n<0 ? (uint64_t)(-(int64_t)errno) : (uint64_t)n;', '}']
    lines.append('int main(void) {')
    lines += [f'  uint64_t r_{r} = {u64(STACK_TOP if r == "rsp" else 0)};' for r in REGS]
    lines.append('  int zf = 0;'); lines += [f'  (void)r_{r};' for r in REGS]
    lines += ['  (void)zf;',f'  goto {label(image.entry)};']
    for pc, returns in sorted(bodies):
        lines.append(f'{label(pc, returns)}: {{'); lines.extend('  '+x for x in bodies[(pc, returns)]); lines.append('}')
    lines.append('}')
    return '\n'.join(lines)+'\n'


def lift_elf(path):
    return emit_c(load_elf(path))

translate = emit_c
