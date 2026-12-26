"""Win64 process-entry model and IR-level Win32 API external-call expansion.

The existing ``chimera.x86_lifter`` decodes and lowers every ordinary x86-64
instruction.  This module drives that same worklist over a mapped ``PeImage``
with Win64 entry facts (RSP = STACK_TOP - 8, i.e. 8 mod 16 as after a ``call``,
and 32-byte shadow space owned by the caller) and intercepts ``call qword ptr
[rip+disp32]`` sites whose IAT slot is bound to a modeled Win32 import.  Each
intercepted call is expanded into a small checked CFG built ONLY from existing
IR nodes/effects in ``chimera.ir.schema``.

No host API is called and no guest code is patched.  Volatile registers
(RCX, RDX, R8, R9, R10, R11) and RFLAGS are marked clobbered on return;
callee-saved registers (RBX, RBP, RDI, RSI, RSP, R12-R15) are preserved.
"""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_REG_RIP

from .elf import PF_R, PF_W
from .ir import schema as ir
from .x86_lifter import (Builder, Facts, MASK, MAX_CALL_DEPTH, MAX_CONTEXTS,
                         MAX_STACK_FACTS, REGS, STACK_LO, Unsupported, decode, lower)
from .memory import STACK_SIZE, STACK_TOP
from . import win32_imports as w32

MAX_STATIC_STRING = 1 << 20

HIDDEN_REGS = ('w32_t0', 'w32_t1', 'w32_t2', 'w32_t3')
VOLATILE_REGS = ('rcx', 'rdx', 'r8', 'r9', 'r10', 'r11')
ENTRY_RSP = STACK_TOP - 8
SYNTH_PC_BASE = 0x0000_0000_7F00_0000
SYNTH_PC_LIMIT = SYNTH_PC_BASE + 0x0010_0000
MAX_INSTRUCTIONS = 100000


class _Synth:
    """Deterministic allocator for synthetic IR block PCs (never mapped)."""

    def __init__(self):
        self._next = SYNTH_PC_BASE

    def next(self) -> int:
        pc = self._next
        self._next += 1
        if self._next >= SYNTH_PC_LIMIT:
            raise Unsupported('Win32 expansion block limit exceeded')
        return pc


class _Block:
    """Thin block-local SSA builder over the existing x86 Builder."""

    def __init__(self):
        self.b = Builder()
        self.ops = self.b.ops

    def read(self, reg: str, w: int = 64):
        return self.b.read(reg, w)

    def write(self, reg: str, atom):
        self.b.write(reg, atom)

    def const(self, value: int, w: int = 64):
        return ir.Const(value & ir.mask(w), w)

    def cast(self, value, w: int, kind: str):
        return self.b.cast(value, w, kind)

    def select(self, cond, yes, no):
        return self.b.select(cond, yes, no)

    def not_(self, value):
        return self.b.boolnot(value)

    def alu(self, op: str, lhs, rhs, w: int):
        out = self.b.value(w)
        self.ops.append(ir.Alu(out, op, lhs, rhs, ()))
        return out

    def zero_flag(self, lhs, rhs, w: int):
        out = self.b.value(w)
        zero = self.b.value('bool')
        self.ops.append(ir.Alu(out, 'sub', lhs, rhs, (('zero', zero),)))
        return zero

    def store(self, addr, src):
        self.ops.append(ir.Store(addr, src))

    def clobber_flags(self):
        for name in ir.FLAGS:
            self.ops.append(ir.WriteFlag(name, None))


@dataclass(frozen=True)
class _Expansion:
    blocks: tuple            # ((pc, effects, terminator), ...); first pc == call_pc
    edges: tuple             # ((dest_pc, returns_ctx, facts), ...)
    needs_memory: bool


def _ret_facts(facts: Facts, rax_value) -> Facts:
    out = facts
    for reg in VOLATILE_REGS:
        out = out.forget(reg)
    out = out.put('rax', rax_value, w=64)
    return out.with_flags(())


def _require_defined(facts: Facts, pc: int, sym, regs):
    for reg, width in regs:
        if not facts.has(reg, width):
            raise Unsupported(
                f'0x{pc:x}: Win32 call {sym.dll}!{sym.name or sym.ordinal} reads '
                f'undefined argument register {reg.upper()}')


def _expand_exit_process(call_pc, nxt, returns, facts, sym, alloc):
    _require_defined(facts, call_pc, sym, (('rcx', 64),))
    b = _Block()
    code = b.read('rcx', 64)
    return _Expansion(((call_pc, tuple(b.ops), ir.Exit(code)),), (), False)


def _expand_get_std_handle(call_pc, nxt, returns, facts, sym, alloc):
    _require_defined(facts, call_pc, sym, (('rcx', 32),))
    b = _Block()
    known = facts.value('rcx')
    if known is not None:
        handle = w32.get_std_handle(known)
        b.write('rax', b.const(handle, 64))
        b.clobber_flags()
        rax_after = handle
    else:
        ecx = b.read('rcx', 32)
        z_in = b.zero_flag(ecx, b.const(w32.STD_INPUT_HANDLE, 32), 32)
        z_out = b.zero_flag(ecx, b.const(w32.STD_OUTPUT_HANDLE, 32), 32)
        z_err = b.zero_flag(ecx, b.const(w32.STD_ERROR_HANDLE, 32), 32)
        handle = b.select(
            z_in, b.const(w32.HANDLE_STDIN, 64),
            b.select(z_out, b.const(w32.HANDLE_STDOUT, 64),
                     b.select(z_err, b.const(w32.HANDLE_STDERR, 64),
                              b.const(w32.INVALID_HANDLE_VALUE, 64))))
        b.write('rax', handle)
        b.clobber_flags()
        rax_after = None
    term = ir.Goto(ir.Key(nxt, returns))
    return _Expansion(((call_pc, tuple(b.ops), term),),
                      ((nxt, returns, _ret_facts(facts, rax_after)),), False)


def _expand_lstrlen_a(image, call_pc, nxt, returns, facts, sym, alloc):
    _require_defined(facts, call_pc, sym, (('rcx', 64),))
    known = facts.value('rcx')
    if known is not None:
        try:
            raw = image.read_static(known, MAX_STATIC_STRING + 1)
        except ValueError as exc:
            raise Unsupported(f'0x{call_pc:x}: lstrlenA: {exc}') from exc
        nul = raw.find(b'\0')
        if nul < 0:
            raise Unsupported(
                f'0x{call_pc:x}: lstrlenA: static string at 0x{known:x} is not NUL-terminated '
                f'within the bounded readable PE mapping')
        b = _Block()
        b.write('rax', b.const(nul, 64))
        b.clobber_flags()
        term = ir.Goto(ir.Key(nxt, returns))
        return _Expansion(((call_pc, tuple(b.ops), term),),
                          ((nxt, returns, _ret_facts(facts, nul)),), False)

    loop_head, loop_next, loop_done = alloc.next(), alloc.next(), alloc.next()
    b0 = _Block()
    ptr = b0.read('rcx', 64)
    b0.write('w32_t0', ptr)
    b0.write('w32_t1', b0.const(0, 64))
    b0.clobber_flags()
    blocks = [(call_pc, tuple(b0.ops), ir.Goto(ir.Key(loop_head, returns)))]

    bh = _Block()
    p = bh.read('w32_t0', 64)
    n = bh.read('w32_t1', 64)
    ch = bh.b.value(8)
    bh.ops.append(ir.Load(ch, p))
    z = bh.zero_flag(ch, bh.const(0, 8), 8)
    blocks.append((loop_head, tuple(bh.ops),
                   ir.Branch(z, ir.Key(loop_done, returns), ir.Key(loop_next, returns))))

    bn = _Block()
    p = bn.read('w32_t0', 64)
    n = bn.read('w32_t1', 64)
    p1 = bn.alu('add', p, bn.const(1, 64), 64)
    n1 = bn.alu('add', n, bn.const(1, 64), 64)
    bn.write('w32_t0', p1)
    bn.write('w32_t1', n1)
    blocks.append((loop_next, tuple(bn.ops), ir.Goto(ir.Key(loop_head, returns))))

    bd = _Block()
    n = bd.read('w32_t1', 64)
    bd.write('rax', n)
    bd.clobber_flags()
    blocks.append((loop_done, tuple(bd.ops), ir.Goto(ir.Key(nxt, returns))))
    return _Expansion(tuple(blocks), ((nxt, returns, _ret_facts(facts, None)),), True)


def _expand_stream_file(call_pc, nxt, returns, facts, sym, alloc, *, reading=False):
    """Synchronous standard streams only; BOOL is distinct from byte count."""
    _require_defined(facts, call_pc, sym,
                     (('rcx', 64), ('rdx', 64), ('r8', 32), ('r9', 64), ('rsp', 64)))
    io_pc, invalid_pc, count_pc, store_pc, done_pc = (alloc.next() for _ in range(5))
    b = _Block()
    hfile, buf = b.read('rcx'), b.read('rdx')
    length = b.cast(b.read('r8', 32), 64, 'zext')
    count_ptr = b.read('r9')
    b.write('w32_t1', buf); b.write('w32_t2', length); b.write('w32_t3', count_ptr)
    # Before CALL, the fifth Win64 argument is at RSP+32 (shadow space).
    addr = b.alu('add', b.read('rsp'), b.const(32), 64)
    overlapped = b.b.value(64); b.ops.append(ir.Load(overlapped, addr))
    sync = b.zero_flag(overlapped, b.const(0), 64)
    if reading:
        valid_handle = b.zero_flag(hfile, b.const(w32.HANDLE_STDIN), 64)
        fd = b.const(0)
    else:
        out = b.zero_flag(hfile, b.const(w32.HANDLE_STDOUT), 64)
        err = b.zero_flag(hfile, b.const(w32.HANDLE_STDERR), 64)
        valid_handle = b.select(out, ir.Const(True, 'bool'), err)
        fd = b.select(out, b.const(1), b.const(2))
    b.write('w32_t0', fd)
    valid = b.select(sync, valid_handle, ir.Const(False, 'bool'))
    blocks = [(call_pc, tuple(b.ops), ir.Branch(valid, ir.Key(io_pc, returns), ir.Key(invalid_pc, returns)))]
    bi = _Block(); bi.write('rax', bi.const(0)); bi.clobber_flags()
    blocks.append((invalid_pc, tuple(bi.ops), ir.Goto(ir.Key(nxt, returns))))
    bio = _Block()
    args = (bio.read('w32_t0'), bio.read('w32_t1'), bio.read('w32_t2'))
    blocks.append((io_pc, tuple(bio.ops), ir.Syscall('read' if reading else 'write', args,
                  'rax', ir.Key(count_pc, returns), (), VOLATILE_REGS, ir.FLAGS)))
    bc = _Block()
    count = bc.read('rax'); bc.write('w32_t2', count)
    # A signed negative service result must not become a successful BOOL.
    sign = bc.alu('lshr', count, bc.const(63), 64)
    ok = bc.zero_flag(sign, bc.const(0), 64)
    check_ptr = alloc.next()
    blocks.append((count_pc, tuple(bc.ops), ir.Branch(ok, ir.Key(check_ptr, returns), ir.Key(invalid_pc, returns))))
    bp = _Block(); ptr = bp.read('w32_t3')
    null = bp.zero_flag(ptr, bp.const(0), 64)
    blocks.append((check_ptr, tuple(bp.ops), ir.Branch(null, ir.Key(done_pc, returns), ir.Key(store_pc, returns))))
    bs = _Block(); bs.store(bs.read('w32_t3'), bs.cast(bs.read('w32_t2'), 32, 'trunc'))
    blocks.append((store_pc, tuple(bs.ops), ir.Goto(ir.Key(done_pc, returns))))
    bd = _Block(); bd.write('rax', bd.const(1)); bd.clobber_flags()
    blocks.append((done_pc, tuple(bd.ops), ir.Goto(ir.Key(nxt, returns))))
    return _Expansion(tuple(blocks), ((nxt, returns, _ret_facts(facts, None)),), True)


def _expand_import(image, sym, call_pc, nxt, returns, facts, alloc):
    fn = w32.function_for(sym.dll, sym.name) if sym.name else None
    if fn is None or w32.function_for_stub(sym.stub) != fn:
        raise Unsupported(
            f'0x{call_pc:x}: import {sym.dll}!{sym.name or sym.ordinal} is not bound to a modeled Win32 stub')
    if fn.name == 'ExitProcess':
        return _expand_exit_process(call_pc, nxt, returns, facts, sym, alloc)
    if fn.name == 'GetStdHandle':
        return _expand_get_std_handle(call_pc, nxt, returns, facts, sym, alloc)
    if fn.name in ('WriteFile', 'ReadFile'):
        return _expand_stream_file(call_pc, nxt, returns, facts, sym, alloc, reading=fn.name == 'ReadFile')
    if fn.name == 'lstrlenA':
        return _expand_lstrlen_a(image, call_pc, nxt, returns, facts, sym, alloc)
    raise Unsupported(f'0x{call_pc:x}: modeled Win32 function {fn.dll}!{fn.name} has no expansion')


def _import_call_symbol(imports, imports_by_stub, ins, pc, facts):
    """Match a call/jmp whose target is a bound modeled Win32 import.

    Recognized forms (all with an 8-byte operand):
      * ``call qword ptr [rip+disp32]`` (FF 15) / ``jmp qword ptr [rip+disp32]`` (FF 25)
        where the resolved address is a bound IAT slot;
      * ``call r64`` (FF /2) / ``jmp r64`` (FF /4) where the register is
        statically known to hold a bound import stub address (typically loaded
        from the patched IAT by an earlier ``mov r64, [rip+disp32]``).
    Returns ``(symbol, is_tail)`` or ``None`` for an ordinary instruction.
    """
    if ins.mnemonic not in ('call', 'jmp') or len(ins.operands) != 1:
        return None
    op = ins.operands[0]
    tail = ins.mnemonic == 'jmp'
    raw = bytes(ins.bytes)
    if op.type == X86_OP_MEM:
        m = op.mem
        if m.segment or m.index or m.base != X86_REG_RIP or op.size != 8:
            return None
        nxt = (pc + ins.size) & MASK
        sym = imports.get((nxt + m.disp) & MASK)
        if sym is None:
            return None
        want = 0x25 if tail else 0x15
        i = 0
        if i < len(raw) and 0x40 <= raw[i] <= 0x4F:
            i += 1
        if len(raw) != i + 6 or raw[i] != 0xFF or raw[i + 1] != want:
            raise Unsupported(f'0x{pc:x}: unsupported encoding for Win32 import {ins.mnemonic}')
        return sym, tail
    if op.type == X86_OP_REG and op.size == 8:
        name = ins.reg_name(op.reg)
        if name not in REGS:
            return None
        value = facts.value(name)
        sym = imports_by_stub.get(value) if value is not None else None
        if sym is None:
            return None
        i = 0
        if i < len(raw) and 0x40 <= raw[i] <= 0x4F:
            i += 1
        extension = 4 if tail else 2
        if (len(raw) != i + 2 or raw[i] != 0xFF or raw[i + 1] >> 6 != 3
                or (raw[i + 1] >> 3) & 7 != extension):
            raise Unsupported(
                f'0x{pc:x}: unsupported register-indirect encoding for Win32 import {ins.mnemonic}')
        return sym, tail
    return None


def _iat_load_symbol(imports, ins, pc):
    """Match ``mov r64, qword ptr [rip+disp32]`` loading a bound IAT slot.

    The mapped IAT slot bytes were patched by the loader to the synthetic stub
    address, so the runtime Load yields exactly that stub; propagating the
    constant into the translation-time facts is therefore sound.
    """
    if ins.mnemonic != 'mov' or len(ins.operands) != 2:
        return None
    dst, src = ins.operands
    if dst.type != X86_OP_REG or dst.size != 8:
        return None
    if src.type != X86_OP_MEM or src.size != 8:
        return None
    m = src.mem
    if m.segment or m.index or m.base != X86_REG_RIP:
        return None
    nxt = (pc + ins.size) & MASK
    sym = imports.get((nxt + m.disp) & MASK)
    if sym is None:
        return None
    name = ins.reg_name(dst.reg)
    if name not in REGS:
        return None
    return name, sym


def _merge(facts_at, pending, queued, key, facts):
    old = facts_at.get(key)
    new = facts if old is None else old.join(facts)
    if old is None and len(facts_at) >= MAX_CONTEXTS:
        raise Unsupported('static context limit exceeded')
    if old != new:
        facts_at[key] = new
        if key not in queued:
            pending.append(key)
            queued.add(key)


def lift_win32_image(image, *, max_instructions: int = MAX_INSTRUCTIONS):
    """Lift a mapped PE32+ image with Win64 entry facts and modeled Win32 calls."""
    from .pe_loader import PeImage
    if not isinstance(image, PeImage):
        raise Unsupported('Win32 lifter requires a PE32+ image from chimera.pe_loader')
    if image.machine != 62:
        raise Unsupported('Win32 lifter requires x86-64 guest code')
    if type(max_instructions) is not int or max_instructions < 1:
        raise Unsupported('invalid instruction budget')
    for seg in image.segments:
        if seg.vaddr < SYNTH_PC_LIMIT and SYNTH_PC_BASE < seg.vaddr + seg.memsz:
            raise Unsupported('PE image overlaps synthetic Win32 expansion block PCs')
    if any(seg.vaddr < STACK_TOP and STACK_LO < seg.vaddr + seg.memsz for seg in image.segments):
        raise Unsupported('PE image overlaps synthetic stack')
    imports = {}
    imports_by_stub = {}
    for imp in image.imports:
        if imp.stub is None:
            raise Unsupported(f'PE import {imp.dll}!{imp.name or imp.ordinal} is not bound to a stub')
        fn = w32.function_for(imp.dll, imp.name) if imp.name else None
        if fn is None or w32.function_for_stub(imp.stub) != fn:
            raise Unsupported(f'PE import {imp.dll}!{imp.name or imp.ordinal} is not a modeled Win32 function')
        imports[imp.iat_slot] = imp
        imports_by_stub[imp.stub] = imp

    cap = Cs(CS_ARCH_X86, CS_MODE_64)
    cap.detail = True
    entry = (image.entry, ())
    # Deterministic synthetic Win64 process-entry context: all GPRs are
    # defined zero (loader-supplied values are not specified by the ABI),
    # RSP = STACK_TOP - 8 (8 mod 16, as after the loader's call), and the
    # 8 bytes at [RSP] hold the synthetic return-address sentinel 0.
    initial = Facts(defined=frozenset(REGS), flags=frozenset(), rax=0, partial=(),
                    vectors=frozenset(), constants=tuple((r, 0) for r in REGS if r not in ('rax', 'rsp')),
                    track_constants=True, flag_values=(), stack_values=(), stack_aliases=(),
                    mmap_results=frozenset(), rsp_mod16=8)
    facts_at = {entry: initial}
    pending = deque([entry])
    queued = {entry}
    insns, owners, bodies = {}, {}, {}
    has_memory = False
    alloc = _Synth()
    while pending:
        node = pending.popleft()
        queued.remove(node)
        pc, returns = node
        if pc not in insns:
            if len(insns) >= max_instructions:
                raise Unsupported('instruction limit exceeded')
            ins = decode(image, cap, pc)
            for addr in range(pc, pc + ins.size):
                if addr in owners and owners[addr] != pc:
                    raise Unsupported(f'0x{pc:x}: overlapping instruction decode')
                owners[addr] = pc
            insns[pc] = ins
        ins = insns[pc]
        facts = facts_at[node]
        nxt = (pc + ins.size) & MASK
        sym = _import_call_symbol(imports, imports_by_stub, ins, pc, facts)
        if sym is not None:
            imp_sym, is_tail = sym
            if is_tail:
                fn = w32.function_for(imp_sym.dll, imp_sym.name) if imp_sym.name else None
                if fn is None or not fn.noreturn:
                    raise Unsupported(
                        f'0x{pc:x}: tail-call jmp to non-noreturn Win32 import '
                        f'{imp_sym.dll}!{imp_sym.name or imp_sym.ordinal} is unsupported')
                if facts.rsp_mod16 != 8:
                    raise Unsupported(
                        f'0x{pc:x}: Win64 tail-call stack alignment is '
                        f'{facts.rsp_mod16!r} mod 16; expected 8 at jmp')
            elif facts.rsp_mod16 != 0:
                raise Unsupported(
                    f'0x{pc:x}: Win64 call site stack alignment is '
                    f'{facts.rsp_mod16!r} mod 16; expected 0 before call')
            expansion = _expand_import(image, imp_sym, pc, nxt, returns, facts, alloc)
            for spc, effects, term in expansion.blocks:
                key = (spc, returns)
                # A worklist join may require relowering the original call
                # site. Replace that body; genuinely duplicated synthetic
                # identities remain an admission error.
                if key in bodies and key != node:
                    raise Unsupported(f'0x{pc:x}: duplicate synthetic expansion block 0x{spc:x}')
                bodies[key] = ir.Block(ir.Key(spc, returns), effects, term)
            has_memory |= expansion.needs_memory
            for dest, ctx, after in expansion.edges:
                _merge(facts_at, pending, queued, (dest, ctx), after)
            continue
        body, edges, needs = lower(ins, facts, returns)
        load_sym = _iat_load_symbol(imports, ins, pc)
        if load_sym is not None:
            reg, imp_sym = load_sym
            edges = [(dest, context, after.put(reg, imp_sym.stub, w=64))
                     for dest, context, after in edges]
        bodies[node] = body
        has_memory |= needs
        for dest, context, after in edges:
            _merge(facts_at, pending, queued, (dest, context), after)

    if has_memory and sum(s.memsz for s in image.segments if s.flags & (PF_R | PF_W)) + STACK_SIZE > 4 * 1024 * 1024:
        raise Unsupported('guest image exceeds 4 MiB emitter limit')
    registers = tuple(ir.RegDecl(r) for r in REGS) + tuple(ir.RegDecl(r) for r in HIDDEN_REGS)
    initial_regs = tuple((r, (ENTRY_RSP if r == 'rsp' else 0) & MASK, MASK) for r in REGS)
    stack = ir.Stack(STACK_LO, STACK_SIZE, b'\x00' * 8) if has_memory else None
    program = ir.Program(
        registers, initial_regs, tuple((flag, None) for flag in ir.FLAGS),
        image.segments, stack, ir.Key(image.entry, ()),
        tuple(bodies[key] for key in sorted(bodies)), (), linux_runtime=False)
    ir.validate(program)
    return program
