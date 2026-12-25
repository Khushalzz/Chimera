"""C lowering for reviewed fixed-buffer v128 slices, not guest ELF execution.

The generated function takes exactly two read-only 16-byte inputs and writes
one 16-byte output after all reads/calculations. No guest pointers, arbitrary
addresses, atomics or host barrier lowering.
"""
from __future__ import annotations
from .vector128 import VectorInstruction,UnsupportedVector,BITWISE

_INPUTS={'sse2':{'rdi':'a','rsi':'b'},'neon':{'x0':'a','x1':'b'}}
_OUTPUT={'sse2':'rdx','neon':'x2'}

def _check(ops,isa):
    if isa not in _INPUTS:raise UnsupportedVector('unknown vector source ISA')
    if type(ops) is not tuple or not 1<=len(ops)<=64:
        raise UnsupportedVector('invalid vector slice size')
    known=set();prefix='xmm' if isa=='sse2' else 'v'
    for i,op in enumerate(ops):
        if type(op) is not VectorInstruction:raise UnsupportedVector('expected typed vector operation')
        if any(r is not None and not r.startswith(prefix) for r in (op.dst,op.lhs,op.rhs)):
            raise UnsupportedVector('mixed vector source ISA')
        if op.alignment!=1:
            raise UnsupportedVector('aligned guest memory form requires an unmodeled ABI guarantee')
        if op.op=='load':
            if op.base not in _INPUTS[isa]:raise UnsupportedVector('load must read a fixed input buffer')
        elif op.op=='store':
            if op.base!=_OUTPUT[isa] or i!=len(ops)-1:
                raise UnsupportedVector('exactly one terminal fixed-output store required')
        elif op.op not in ('move','add','sub',*BITWISE):
            raise UnsupportedVector('unsupported vector operation')
        for r in (op.lhs,op.rhs):
            if r is not None and r not in known:
                raise UnsupportedVector(f'undefined vector input {r}')
        if op.dst is not None:known.add(op.dst)
    if ops[-1].op!='store':raise UnsupportedVector('terminal output store missing')
    return known

_SYMBOL={'add':'+','sub':'-','xor':'^','and':'&','or':'|'}

def _helper(op,width,mode):
    """Internal functions use only generator-controlled operation and width."""
    name=f'v_{op}_{width}'
    symbol=_SYMBOL[op]
    lines=[f'static v128 {name}(v128 a, v128 b) {{','  v128 r;']
    if mode=='vector':
        vector_type=f'vu{width if op not in BITWISE else 8}'
        lines += [f'  {vector_type} x, y, z;',
                  '  memcpy(&x, a.b, 16); memcpy(&y, b.b, 16);',
                  f'  z = x {symbol} y;',
                  '  memcpy(r.b, &z, 16);']
    elif op in BITWISE:
        lines.append(f'  for (unsigned i=0;i<16;i++) r.b[i]=(unsigned char)(a.b[i] {symbol} b.b[i]);')
    else:
        n=width//8
        lines += [f'  for (unsigned i=0;i<16;i+={n}) {{',
                  '    uint64_t x=0, y=0;',
                  f'    for (unsigned j=0;j<{n};j++) {{',
                  '      x |= (uint64_t)a.b[i+j] << (8*j);',
                  '      y |= (uint64_t)b.b[i+j] << (8*j);',
                  '    }',
                  f'    uint64_t z=x {symbol} y;',
                  f'    for (unsigned j=0;j<{n};j++) r.b[i+j]=(unsigned char)(z >> (8*j));',
                  '  }']
    lines += ['  return r;','}']
    return lines

def emit_vector_c(ops,isa,*,mode='scalar'):
    """Lower fixed input/output slices to a C function, without executing it.

    Caller owns the buffers. Length/null validation occurs before any access.
    All inputs are loaded into local vectors before the single terminal store,
    so output/input aliasing is allowed. Invalid non-null host pointers remain
    outside the reviewed caller contract; this is not a sandbox.
    """
    if mode not in ('scalar','vector'):raise UnsupportedVector('unknown vector lowering mode')
    regs=_check(ops,isa)
    lines=['/* CHIMERA fixed-buffer v128 lowering */','#include <stdint.h>','#include <stddef.h>','#include <string.h>','#include <limits.h>',
           '#if CHAR_BIT != 8','#error "V128 requires 8-bit bytes"','#endif',
           'typedef struct { unsigned char b[16]; } v128;']
    if mode=='vector':
        lines += ['#if !defined(__GNUC__) && !defined(__clang__)','#error "vector mode requires GCC or Clang vector_size support"','#endif',
                  '#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__','#error "vector lane lowering requires little endian target"','#endif']
        lines += [f'typedef uint{w}_t vu{w} __attribute__((vector_size(16)));' for w in (8,16,32,64)]
        lines += [f'_Static_assert(sizeof(vu{w})==16, "expected 128-bit compiler vector");' for w in (8,16,32,64)]
    pairs=sorted({(op.op,op.width) for op in ops if op.op in _SYMBOL})
    for op,width in pairs:lines+=_helper(op,width,mode)
    lines += ['int chimera_slice(const unsigned char *a, size_t a_len, const unsigned char *b, size_t b_len, unsigned char *out, size_t out_len) {',
              '  if (!a || !b || !out || a_len!=16 || b_len!=16 || out_len!=16) return 1;']
    for r in sorted(regs):lines.append(f'  v128 r_{r};')
    for op in ops:
        if op.op=='load':lines.append(f'  memcpy(r_{op.dst}.b, {_INPUTS[isa][op.base]}, 16);')
        elif op.op=='move':lines.append(f'  r_{op.dst}=r_{op.lhs};')
        elif op.op=='store':lines.append(f'  memcpy(out, r_{op.lhs}.b, 16);')
        else:lines.append(f'  r_{op.dst}=v_{op.op}_{op.width}(r_{op.lhs},r_{op.rhs});')
    return '\n'.join(lines+['  return 0;','}'])+'\n'
