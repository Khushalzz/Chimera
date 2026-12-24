"""Lower validated typed guest IR to portable C; no instruction decoding."""
from .ir import schema as ir
from .elf import PF_R,PF_W
def u64(value):return f'UINT64_C(0x{value & ((1<<64)-1):016x})'
def label(key):return f'L_{key.pc:x}'+''.join(f'_r{r:x}' for r in key.context)
def memory_lines(p,freestanding=False):
    STACK_LO=p.stack.base if p.stack else 0
    STACK_TOP=p.stack.top if p.stack else 0
    STACK_SIZE=p.stack.size if p.stack else 1
    lines=[]
    segs = [(i,s) for i,s in enumerate(p.segments) if s.memsz > 0 and s.flags & (PF_R|PF_W)]
    if sum(s.memsz for _,s in segs)+STACK_SIZE > 4*1024*1024: raise ir.InvalidIR('guest image exceeds 4 MiB emitter limit')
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
    if freestanding:
        lines=[line.replace('static unsigned char *guest_ptr','static inline __attribute__((always_inline)) unsigned char *guest_ptr').replace('static uint64_t guest_write','static inline __attribute__((always_inline)) uint64_t guest_write') for line in lines]
        lines=[line for line in lines if 'return n<0 ?' not in line]
        lines=[('  return chimera_write(fd,p,count);' if 'ssize_t n=write(' in line else line) for line in lines]
    return lines

_FREESTANDING_HEADER = r"""
#include <stdint.h>
#include <stddef.h>
#if !defined(__aarch64__)
#error Freestanding bridge requires AArch64 output
#endif
static inline __attribute__((always_inline,noreturn)) void chimera_exit(uint64_t status) {
  register uint64_t x0 __asm__("x0")=status;
  register uint64_t x8 __asm__("x8")=93;
  __asm__ volatile("svc #0" : : "r"(x0),"r"(x8) : "memory","cc");
  __builtin_unreachable();
}
static inline __attribute__((always_inline)) uint64_t chimera_write(uint64_t fd, const void *ptr, uint64_t count) {
  register uint64_t x0 __asm__("x0")=fd;
  register uint64_t x1 __asm__("x1")=(uint64_t)(uintptr_t)ptr;
  register uint64_t x2 __asm__("x2")=count;
  register uint64_t x8 __asm__("x8")=64;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x8) : "memory","cc");
  return x0;
}
static void chimera_diag(const char *text) {
  size_t n=0; while (text[n]) n++;
  (void)chimera_write(2,text,n);
}
#define _exit(status) chimera_exit((uint64_t)(status))
#define fputs(text,stream) chimera_diag(text)
#define fprintf(stream,format,...) chimera_diag(format)
"""
def emit_c(p:ir.Program,*,freestanding=False)->str:
    ir.validate(p)
    if p.linux_runtime:raise ir.InvalidIR('virtual Linux runtime unsupported by AOT C lowerer')
    if ir.has_vector_ir(p):raise ir.InvalidIR('v128 whole-guest IR is reference-only; C lowering unsupported')
    if any(type(b.terminator) is ir.Syscall and b.terminator.service=='read' for b in p.blocks):
        raise ir.InvalidIR('virtual stdin read unsupported by AOT C lowerer')
    if freestanding and p.stack is not None and p.stack.initial:
        raise ir.InvalidIR('initialized entry stack not supported by freestanding bridge')
    lines=['/* CHIMERA typed guest IR AOT output */','#include <stdint.h>','#include <stddef.h>','#include <unistd.h>','#include <errno.h>','#include <stdio.h>']
    uses_memory=any(any(type(op) in (ir.Load,ir.Store,ir.Push64,ir.Pop64) for op in b.effects) or type(b.terminator) in (ir.Call,ir.Ret,ir.Syscall,ir.DynamicCall,ir.DynamicRet) for b in p.blocks)
    if freestanding:lines=_FREESTANDING_HEADER.splitlines()
    if uses_memory:lines+=memory_lines(p,freestanding)
    lines+=['static void ir_undefined(void){fputs("CHIMERA: undefined architectural state\\n",stderr);_exit(125);}',
            'static uint64_t ir_ashr(uint64_t x,uint64_t c,unsigned w){ c&=(w-1); uint64_t m=w==64?UINT64_MAX:(UINT64_C(1)<<w)-1; x&=m; if (!c) return x; uint64_t r=x>>c; if(x&(UINT64_C(1)<<(w-1))) r|=(m<<(w-c))&m; return r; }',
            'static unsigned parity8(uint64_t x){ x &= 255; x^=x>>4; x^=x>>2; x^=x>>1; return (unsigned)(!(x&1)); }']
    widths={r.name:r.width for r in p.registers}
    initial={r:(v,d) for r,v,d in p.initial_regs};init_flags=dict(p.initial_flags)
    lines.append('__attribute__((noreturn)) void _start(void) {' if freestanding else 'int main(void) {')
    dynamic=any(type(b.terminator) in (ir.DynamicCall,ir.DynamicRet) for b in p.blocks)
    if dynamic:lines.append('  uint64_t shadow_pc[128], shadow_sp[128], depth=0, budget=0;')
    for name,w in widths.items():
        value,known=initial.get(name,(0,0))
        lines.append(f'  uint64_t r_{name}={u64(value)}, d_{name}={u64(known)};')
    for flag in ir.FLAGS:
        v=init_flags.get(flag);lines.append(f'  unsigned f_{flag}={int(bool(v))}, df_{flag}={int(v is not None)};')
    if uses_memory and p.stack is not None and p.stack.initial:
        payload=p.stack.initial;offset=p.stack.size-len(payload)
        lines.append('  static const unsigned char entry_bytes[] = {')
        for i in range(0,len(payload),24):lines.append('    '+','.join(f'0x{x:02x}' for x in payload[i:i+24])+',')
        lines.append('  };')
        lines.append(f'  for(size_t i=0;i<sizeof(entry_bytes);i++) {{ stack_bytes[{offset}+i]=entry_bytes[i]; stack_defined[{offset}+i]=1; }}')
    lines.append(f'  goto {label(p.entry)};')
    def atom(a):return u64(int(a.value)) if type(a) is ir.Const else f'v_{a.id}'
    def vname(v):return f'v_{v.id}'
    def define(v,expr):return f'uint64_t {vname(v)} = ({expr});'
    def write_reg(name,value,w,policy='replace',lsb=0):
        full=ir.mask(widths[name]);field=ir.mask(w)<<lsb
        if policy in ('replace','zero_extend'):return [f'r_{name}=({value}) & {u64(ir.mask(w))}; d_{name}={u64(full)};']
        return [f'r_{name}=(r_{name}&~{u64(field)})|((({value})&{u64(ir.mask(w))})<<{lsb}); d_{name}|={u64(field)};']
    def check_reg(name,field):return f'if ((d_{name}&{u64(field)})!={u64(field)}) ir_undefined();'
    for b in sorted(p.blocks,key=lambda b:b.key):
        lines.append(f'{label(b.key)}: {{');body=[];pc=u64(b.key.pc)
        if dynamic:body.append('if (++budget>UINT64_C(1000000)) { fputs("CHIMERA: dynamic block budget exceeded\\n",stderr);_exit(125); }')
        for op in b.effects:
            if type(op) is ir.ReadReg:
                field=ir.mask(op.out.ty)<<op.lsb;body.append(check_reg(op.reg,field))
                body.append(define(op.out,f'(r_{op.reg}>>{op.lsb}) & {u64(ir.mask(op.out.ty))}'))
            elif type(op) is ir.WriteReg:body.extend(write_reg(op.reg,atom(op.src),op.src.ty,op.policy,op.lsb))
            elif type(op) is ir.ReadFlag:
                body.append(f'if (!df_{op.name}) ir_undefined();');body.append(define(op.out,f'f_{op.name}'))
            elif type(op) is ir.WriteFlag:
                if op.src is None:body.append(f'df_{op.name}=0;')
                else:body.append(f'f_{op.name}=(unsigned){atom(op.src)}; df_{op.name}=1;')
            elif type(op) is ir.Alu:
                a,c=atom(op.lhs),atom(op.rhs);w=op.out.ty;sign=u64(1<<(w-1));m=u64(ir.mask(w));r=vname(op.out)
                if op.op=='ashr':body.append(define(op.out,f'ir_ashr({a},{c},{w})'))
                elif op.op in ('shl','lshr'):
                    symbol='<<' if op.op=='shl' else '>>'
                    body.append(define(op.out,f'(({a}) {symbol} ({c}&{w-1})) & {m}'))
                else:
                    symbol={'add':'+','sub':'-','mul':'*','and':'&','or':'|','xor':'^'}[op.op]
                    body.append(define(op.out,f'(({a}) {symbol} ({c})) & {m}'))
                for kind,v in op.flags:
                    expressions={'zero':f'{r}==0','sign':f'({r}&{sign})!=0','parity':f'parity8({r})','carry':f'{r}<{a}','borrow':f'{a}<{c}','aux':f'(({a}^{c}^{r})&16)!=0','overflow':f'({("~" if op.op=="add" else "")}({a}^{c})&({a}^{r})&{sign})!=0'}
                    body.append(define(v,expressions[kind]))
            elif type(op) is ir.Cast:
                value=atom(op.src);m=u64(ir.mask(op.out.ty))
                if op.kind=='sext':
                    sign=u64(1<<(op.src.ty-1));value=f'(({value}^{sign})-{sign})'
                body.append(define(op.out,f'{value}&{m}'))
            elif type(op) is ir.BoolNot:body.append(define(op.out,f'!{atom(op.src)}'))
            elif type(op) is ir.Select:body.append(define(op.out,f'{atom(op.cond)} ? {atom(op.yes)} : {atom(op.no)}'))
            elif type(op) is ir.Load:body.append(define(op.out,f'guest_load({atom(op.addr)},{op.out.ty//8},{pc})'))
            elif type(op) is ir.Store:body.append(f'guest_store({atom(op.addr)},{op.src.ty//8},{atom(op.src)},{pc});')
            elif type(op) is ir.Push64:
                body.append(check_reg(op.stack_reg,ir.mask(64)));body.append(f'guest_push64(&r_{op.stack_reg},{atom(op.src)},{pc});')
            elif type(op) is ir.Pop64:
                body.append(check_reg(op.stack_reg,ir.mask(64)));body.append(define(op.out,f'guest_pop64(&r_{op.stack_reg},{pc})'))
            else:raise ir.InvalidIR('unknown effect')
        t=b.terminator
        if type(t) is ir.Goto:body.append(f'goto {label(t.target)};')
        elif type(t) is ir.Branch:body.append(f'if ({atom(t.cond)}) goto {label(t.yes)}; else goto {label(t.no)};')
        elif type(t) is ir.Call:
            body.append(check_reg(t.stack_reg,ir.mask(64)));body.append(f'guest_push64(&r_{t.stack_reg},{u64(t.return_pc)},{pc}); goto {label(t.target)};')
        elif type(t) is ir.Ret:
            body.append(check_reg(t.stack_reg,ir.mask(64)));body.append(f'if (guest_peek64(r_{t.stack_reg},{pc}) != {u64(t.expected)}) {{ fputs("CHIMERA: return continuation mismatch\\n",stderr); _exit(125); }}')
            body.append(f'r_{t.stack_reg}+=UINT64_C(8); goto {label(t.target)};')
        elif type(t) is ir.LinkCall:body+=write_reg(t.link_reg,u64(t.return_pc),64);body.append(f'goto {label(t.target)};')
        elif type(t) is ir.LinkRet:
            body.append(check_reg(t.link_reg,ir.mask(64)));body.append(f'if (r_{t.link_reg}!={u64(t.expected)}) {{ fputs("CHIMERA: return continuation mismatch\\n",stderr); _exit(125); }} goto {label(t.target)};')
        elif type(t) is ir.DynamicCall:
            body.append(check_reg(t.stack_reg,ir.mask(64)))
            body.append('if (depth>=128) { fputs("CHIMERA: dynamic call depth limit\\n",stderr);_exit(125); }')
            body.append(f'guest_push64(&r_{t.stack_reg},{u64(t.continuation.pc)},{pc}); shadow_pc[depth]={u64(t.continuation.pc)}; shadow_sp[depth]=r_{t.stack_reg}; ++depth; goto {label(t.target)};')
        elif type(t) is ir.DynamicRet:
            body.append(check_reg(t.stack_reg,ir.mask(64)))
            body.append(f'if (!depth || r_{t.stack_reg}!=shadow_sp[depth-1] || guest_peek64(r_{t.stack_reg},{pc})!=shadow_pc[depth-1]) {{ fputs("CHIMERA: dynamic return continuation mismatch\\n",stderr);_exit(125); }}')
            body.append('switch(shadow_pc[depth-1]) {')
            for dest in t.allowed:body.append(f'case {u64(dest.pc)}: --depth; r_{t.stack_reg}+=UINT64_C(8); goto {label(dest)};')
            body.append('default: fputs("CHIMERA: dynamic return site unsupported\\n",stderr);_exit(125); }')
        elif type(t) is ir.Syscall:
            args=','.join(map(atom,t.args));body+=write_reg(t.result_reg,f'guest_write({args})',64)
            for name,c in t.set_regs:body+=write_reg(name,atom(c),c.ty)
            for name in t.undef_regs:body.append(f'd_{name}=0;')
            for name in t.undef_flags:body.append(f'df_{name}=0;')
            body.append(f'goto {label(t.next)};')
        elif type(t) is ir.Exit:body.append(f'_exit((int)({atom(t.status)} & 255));')
        else:raise ir.InvalidIR('unknown terminator')
        lines.extend('  '+s for s in body);lines.append('}')
    lines.append('}')
    return '\n'.join(lines)+'\n'
