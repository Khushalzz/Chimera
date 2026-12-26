"""Lower validated typed guest IR to portable C; no instruction decoding."""
from .ir import schema as ir
from .elf import PF_R,PF_W
from .memory import MAX_MEMORY,VIRTUAL_ARENA_LO,VIRTUAL_ARENA_SIZE,PAGE_SIZE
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

def runtime_memory_lines(p):
    """Opt-in virtual Linux backing; resolution is separate from stack effects."""
    total=sum(s.memsz for s in p.segments)+(p.stack.size if p.stack else 0)
    if total>MAX_MEMORY:raise ir.InvalidIR('guest memory limit exceeded')
    # Keep source generation bounded; large zero-filled guest mappings use BSS.
    if sum(len(s.data) for s in p.segments)>4*1024*1024:raise ir.InvalidIR('guest image payload exceeds 4 MiB emitter limit')
    lo=p.stack.base if p.stack else 0;hi=p.stack.top if p.stack else 0
    lines=[]
    for i,s in enumerate(p.segments):
        if not s.flags&(PF_R|PF_W):continue
        lines.append(f'static unsigned char guest_seg_{i}[{s.memsz}] = {{')
        for j in range(0,len(s.data),24):lines.append('  '+','.join(f'0x{b:02x}' for b in s.data[j:j+24])+',')
        if not s.data:lines.append('  0,')
        lines.append('};')
    lines.extend([f'#define STACK_LO {u64(lo)}',f'#define STACK_HI {u64(hi)}',
                  f'#define ARENA_LO {u64(VIRTUAL_ARENA_LO)}',f'#define ARENA_SIZE {u64(VIRTUAL_ARENA_SIZE)}',
                  f'#define PAGE_BYTES {u64(PAGE_SIZE)}',f'#define MAX_MAPPED {u64(MAX_MEMORY)}',
                  '#define USER_LIMIT UINT64_C(0x800000000000)',
                  f'static unsigned char stack_bytes[{p.stack.size if p.stack else 1}],stack_defined[{p.stack.size if p.stack else 1}];',
                  f'static unsigned char virtual_arena[{VIRTUAL_ARENA_SIZE}];',
                  f'static uint64_t arena_ends[{VIRTUAL_ARENA_SIZE//PAGE_SIZE}],arena_used=0, mapped_total={u64(total)};',
                  'static uint64_t guest_fs=0,guest_tid_address=0,guest_output_count=0;',
                  'enum guest_fault { G_OK, G_RANGE, G_PERMISSION, G_UNMAPPED };',
                  'static unsigned char *guest_resolve(uint64_t addr,uint64_t count,unsigned permission,enum guest_fault *fault) {',
                  '  *fault=G_RANGE; if (!count || count-1>UINT64_MAX-addr) return NULL;',
                  '  *fault=G_OK;',
                  '  if (addr>=STACK_LO && addr<STACK_HI && count<=STACK_HI-addr) return stack_bytes+(size_t)(addr-STACK_LO);'])
    # The schema guarantees non-overlapping static ranges and reserved arena.
    for i,s in enumerate(p.segments):
        base,length=u64(s.vaddr),u64(s.memsz)
        lines.append(f'  if (addr>={base} && addr-{base}<{length} && count<={length}-(addr-{base})) {{')
        if s.flags&(PF_R|PF_W):
            lines.append(f'    if (!({s.flags}u&permission)) {{ *fault=G_PERMISSION;return NULL; }}')
            lines.append(f'    return guest_seg_{i}+(size_t)(addr-{base});')
        else:lines.append('    *fault=G_PERMISSION;return NULL;')
        lines.append('  }')
    lines.extend([
      '  if (addr>=ARENA_LO && addr-ARENA_LO<arena_used) {',
      '    uint64_t off=addr-ARENA_LO;',
      '    uint64_t end=arena_ends[off/PAGE_BYTES];',
      '    if(off<end && count<=end-off) return virtual_arena+(size_t)off;',
      '  }',
      '  *fault=G_UNMAPPED;return NULL;',
      '}',
      'static unsigned char *guest_ptr(uint64_t addr,uint64_t count,unsigned permission,uint64_t pc) {',
      '  enum guest_fault fault;unsigned char *p=guest_resolve(addr,count,permission,&fault);',
      '  if (!p) {',
      '    if(fault==G_RANGE) fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx: invalid range %llu+%llu\\n",(unsigned long long)pc,(unsigned long long)addr,(unsigned long long)count);',
      '    else if(fault==G_PERMISSION) fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx: permission denied at 0x%llx\\n",(unsigned long long)pc,(unsigned long long)addr);',
      '    else fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx: unmapped or cross-region access 0x%llx+%llu\\n",(unsigned long long)pc,(unsigned long long)addr,(unsigned long long)count);',
      '    _exit(125);',
      '  }',
      '  if(addr>=STACK_LO && addr<STACK_HI && count<=STACK_HI-addr) {',
      '    size_t off=(size_t)(addr-STACK_LO);',
      '    if(permission==4u) for(size_t i=0;i<(size_t)count;i++) if(!stack_defined[off+i]) { fputs("CHIMERA: undefined synthetic stack read\\n",stderr);_exit(125); }',
      '    if(permission==2u) for(size_t i=0;i<(size_t)count;i++) stack_defined[off+i]=1;',
      '  } return p;',
      '}',
      'static uint64_t guest_load(uint64_t addr,unsigned width,uint64_t pc){unsigned char *p=guest_ptr(addr,width,4u,pc);uint64_t v=0;for(unsigned i=0;i<width;i++)v|=(uint64_t)p[i]<<(8*i);return v;}',
      'static void guest_store(uint64_t addr,unsigned width,uint64_t value,uint64_t pc){unsigned char *p=guest_ptr(addr,width,2u,pc);for(unsigned i=0;i<width;i++)p[i]=(unsigned char)(value>>(8*i));}',
      'static void guest_stack_fault(void){fputs("CHIMERA: synthetic stack bounds fault\\n",stderr);_exit(125);}',
      'static void guest_push64(uint64_t *rsp,uint64_t v,uint64_t pc){if(STACK_HI-STACK_LO<8 || *rsp<STACK_LO+8 || *rsp>STACK_HI)guest_stack_fault();uint64_t next=*rsp-8;guest_store(next,8,v,pc);*rsp=next;}',
      'static uint64_t guest_peek64(uint64_t rsp,uint64_t pc){if(STACK_HI-STACK_LO<8 || rsp<STACK_LO || rsp>STACK_HI-8)guest_stack_fault();return guest_load(rsp,8,pc);}',
      'static uint64_t guest_pop64(uint64_t *rsp,uint64_t pc){uint64_t v=guest_peek64(*rsp,pc);*rsp+=8;return v;}',
      'static uint64_t guest_write(uint64_t fd,uint64_t addr,uint64_t count,uint64_t pc){',
      '  if(fd!=1 && fd!=2){fputs("CHIMERA: only stdout/stderr supported by write shim\\n",stderr);_exit(125);}',
      '  if(count>UINT64_C(4194304)-guest_output_count){fputs("CHIMERA: reference output budget exceeded\\n",stderr);_exit(125);}',
      '  if(!count)return 0;',
      '  unsigned char *p=guest_ptr(addr,count,4u,pc);uint64_t done=0;',
      '  while(done<count){ssize_t n=write((int)fd,p+(size_t)done,(size_t)(count-done));if(n<0&&errno==EINTR)continue;if(n<=0){fputs("CHIMERA: host output failed\\n",stderr);_exit(125);}done+=(uint64_t)n;}',
      '  guest_output_count+=count;return count;',
      '}',
      'static int valid_user(uint64_t addr,unsigned width,unsigned perm){enum guest_fault fault;return addr<USER_LIMIT && width<=USER_LIMIT-addr && guest_resolve(addr,width,perm,&fault)!=NULL;}',
      'static uint64_t guest_arch_prctl(uint64_t command,uint64_t arg,uint64_t pc){',
      '  if(command==UINT64_C(0x1002)){if(arg>=USER_LIMIT)return (uint64_t)-22;if(arg&&!valid_user(arg,1,4u))return (uint64_t)-14;guest_fs=arg;return 0;}',
      '  if(command==UINT64_C(0x1003)){if(!valid_user(arg,8,2u))return (uint64_t)-14;guest_store(arg,8,guest_fs,pc);return 0;}',
      '  return (uint64_t)-22;',
      '}',
      'static uint64_t guest_set_tid_address(uint64_t addr){if(addr>=USER_LIMIT || (addr&&!valid_user(addr,4,2u)))return (uint64_t)-14;guest_tid_address=addr;return 1;}',
      'static uint64_t guest_mmap_anon(uint64_t addr,uint64_t length,uint64_t prot,uint64_t flags,uint64_t fd,uint64_t offset){',
      '  if(addr||!length||length>ARENA_SIZE||prot!=3||flags!=UINT64_C(0x22)||fd!=UINT64_MAX||offset)return (uint64_t)-22;',
      '  uint64_t size=(length+PAGE_BYTES-1)&~(PAGE_BYTES-1);',
      '  if(size>ARENA_SIZE-arena_used || size>MAX_MAPPED-mapped_total)return (uint64_t)-12;',
      '  uint64_t result=ARENA_LO+arena_used;arena_used+=size;mapped_total+=size;',
      '  for(uint64_t i=arena_used-size;i<arena_used;i+=PAGE_BYTES)arena_ends[i/PAGE_BYTES]=arena_used;',
      '  return result;',
      '}',
      'static uint64_t guest_munmap(uint64_t addr,uint64_t length){',
      '  if(addr<ARENA_LO || addr-ARENA_LO>=ARENA_SIZE || addr%PAGE_BYTES || !length || length>ARENA_SIZE-(addr-ARENA_LO))return (uint64_t)-22;',
      '  uint64_t start=addr-ARENA_LO;',
      '  for(uint64_t i=start/PAGE_BYTES;i && arena_ends[i-1]>start;--i)arena_ends[i-1]=start;',
      '  for(uint64_t i=start;i<start+length;i+=PAGE_BYTES){if(arena_ends[i/PAGE_BYTES])mapped_total-=PAGE_BYTES;arena_ends[i/PAGE_BYTES]=0;}',
      '  return 0;',
      '}',
      'static uint64_t guest_fs_load(uint64_t disp,unsigned width,uint64_t pc){',
      '  uint64_t addr=0;int valid=guest_fs!=0;',
      '  if(disp&(UINT64_C(1)<<63)){uint64_t mag=UINT64_C(0)-disp;if(mag>guest_fs)valid=0;else addr=guest_fs-mag;}',
      '  else {if(disp>UINT64_MAX-guest_fs)valid=0;else addr=guest_fs+disp;}',
      '  if(!valid || !valid_user(addr,width,4u)){fputs("CHIMERA: invalid virtual FS read\\n",stderr);_exit(125);}',
      '  return guest_load(addr,width,pc);',
      '}',
      'static void guest_fs_store(uint64_t disp,unsigned width,uint64_t value,uint64_t pc){',
      '  uint64_t addr=0;int valid=guest_fs!=0;',
      '  if(disp&(UINT64_C(1)<<63)){uint64_t mag=UINT64_C(0)-disp;if(mag>guest_fs)valid=0;else addr=guest_fs-mag;}',
      '  else {if(disp>UINT64_MAX-guest_fs)valid=0;else addr=guest_fs+disp;}',
      '  if(!valid || !valid_user(addr,width,2u)){fputs("CHIMERA: invalid virtual FS write\\n",stderr);_exit(125);}',
      '  guest_store(addr,width,value,pc);',
      '}'])
    if any(type(b.terminator) is ir.Syscall and b.terminator.service in
           ('poll_stdio','open_denied','ioctl_nontty','writev_stdio') for b in p.blocks):
        lines+=runtime_stdio_lines()
    return lines

def runtime_stdio_lines():
    """Bounded, deterministic guest-only startup/output service subset."""
    return [
      '#define GUEST_IOV_MAX 16u',
      '#define GUEST_IO_MAX UINT64_C(4194304)',
      'static unsigned char guest_output_snapshot[4194304];',
      'static unsigned char *guest_checked(uint64_t addr,uint64_t count,unsigned permission){enum guest_fault fault;return guest_resolve(addr,count,permission,&fault);}',
      'static void guest_require_defined(uint64_t addr,uint64_t count){',
      '  if(addr>=STACK_LO && addr<STACK_HI && count<=STACK_HI-addr){',
      '    size_t off=(size_t)(addr-STACK_LO);for(size_t i=0;i<(size_t)count;i++)if(!stack_defined[off+i]){fputs("CHIMERA: undefined synthetic stack read\\n",stderr);_exit(125);}',
      '  }',
      '}',
      'static uint64_t guest_decode_le(const unsigned char *p,unsigned width){uint64_t v=0;for(unsigned i=0;i<width;i++)v|=(uint64_t)p[i]<<(8*i);return v;}',
      'static uint64_t guest_poll_stdio(uint64_t addr,uint64_t nfds,uint64_t timeout,uint64_t pc){',
      '  if(nfds!=3 || timeout!=0)return (uint64_t)-22;',
      '  if(!guest_checked(addr,24,2u))return (uint64_t)-14;',
      '  const unsigned char *inputs[3];unsigned char snapshot[24];',
      '  for(unsigned i=0;i<3;i++){inputs[i]=guest_checked(addr+8*i,6,4u);if(!inputs[i])return (uint64_t)-14;}',
      '  for(unsigned i=0;i<3;i++)guest_require_defined(addr+8*i,6);',
      '  for(unsigned i=0;i<3;i++){',
      '    if(guest_decode_le(inputs[i],4)!=i || guest_decode_le(inputs[i]+4,2)!=0)return (uint64_t)-22;',
      '    for(unsigned j=0;j<6;j++)snapshot[8*i+j]=inputs[i][j];',
      '    snapshot[8*i+6]=0;snapshot[8*i+7]=0;',
      '  }',
      '  unsigned char *dst=guest_ptr(addr,24,2u,pc);for(unsigned i=0;i<24;i++)dst[i]=snapshot[i];return 0;',
      '}',
      'static uint64_t guest_open_denied(uint64_t path,uint64_t flags,uint64_t mode){(void)path;(void)flags;(void)mode;return (uint64_t)-13;}',
      'static uint64_t guest_ioctl_nontty(uint64_t fd,uint64_t request,uint64_t arg){(void)arg;if(fd>2)return (uint64_t)-9;return request==UINT64_C(0x5413)?(uint64_t)-25:(uint64_t)-22;}',
      'static uint64_t guest_writev_stdio(uint64_t fd,uint64_t addr,uint64_t count){',
      '  if(fd!=1 && fd!=2)return (uint64_t)-9;',
      '  if(count>GUEST_IOV_MAX)return (uint64_t)-22;',
      '  if(!count)return 0;',
      '  const unsigned char *table=guest_checked(addr,16*count,4u);if(!table)return (uint64_t)-14;',
      '  guest_require_defined(addr,16*count);',
      '  uint64_t bases[GUEST_IOV_MAX],lengths[GUEST_IOV_MAX],total=0;',
      '  const unsigned char *payloads[GUEST_IOV_MAX];',
      '  for(unsigned i=0;i<(unsigned)count;i++){',
      '    bases[i]=guest_decode_le(table+16*i,8);lengths[i]=guest_decode_le(table+16*i+8,8);',
      '    if(lengths[i]>GUEST_IO_MAX-total)return (uint64_t)-22;',
      '    total+=lengths[i];',
      '  }',
      '  for(unsigned i=0;i<(unsigned)count;i++){',
      '    payloads[i]=NULL;if(!lengths[i])continue;',
      '    payloads[i]=guest_checked(bases[i],lengths[i],4u);if(!payloads[i])return (uint64_t)-14;',
      '  }',
      '  for(unsigned i=0;i<(unsigned)count;i++)if(lengths[i])guest_require_defined(bases[i],lengths[i]);',
      '  if(total>GUEST_IO_MAX-guest_output_count)return (uint64_t)-12;',
      '  size_t offset=0;',
      '  for(unsigned i=0;i<(unsigned)count;i++)for(size_t j=0;j<(size_t)lengths[i];j++)guest_output_snapshot[offset++]=payloads[i][j];',
      '  if(total){FILE *stream=fd==1?stdout:stderr;if(fwrite(guest_output_snapshot,1,(size_t)total,stream)!=(size_t)total || fflush(stream)!=0){fputs("CHIMERA: host output failed\\n",stderr);_exit(125);}}',
      '  guest_output_count+=total;return total;',
      '}']

def vector_lines(p,uses_vector_memory):
    """Portable by-value 16-byte vector helpers for explicit v128 IR only."""
    lines=['#include <limits.h>','#if CHAR_BIT != 8','#error "v128 needs 8-bit bytes"','#endif',
           'typedef struct { unsigned char b[16]; } ir_v128;',
           'static ir_v128 ir_vmovd(uint64_t x) { ir_v128 r={{0}}; for(unsigned i=0;i<8;i++) r.b[i]=(unsigned char)(x>>(8*i)); return r; }',
           'static ir_v128 ir_vloadq(uint64_t addr,uint64_t pc){ir_v128 r={{0}};uint64_t v=guest_load(addr,8,pc);for(unsigned i=0;i<8;i++)r.b[i]=(unsigned char)(v>>(8*i));return r;}',
           'static void ir_vstoreq(uint64_t addr,ir_v128 value,uint64_t pc){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)value.b[i]<<(8*i);guest_store(addr,8,v,pc);}',
           'static uint64_t ir_vmovd_extract(ir_v128 x) { uint64_t v=0; for(unsigned i=0;i<8;i++)v|=(uint64_t)x.b[i]<<(8*i); return v; }',
           'static ir_v128 ir_vmuludq(ir_v128 a,ir_v128 b){ir_v128 r={{0}};for(unsigned i=0;i<2;i++){uint64_t av=ir_vmovd_extract((ir_v128){{a.b[8*i],a.b[8*i+1],a.b[8*i+2],a.b[8*i+3],0,0,0,0,0,0,0,0,0,0,0,0}});uint64_t bv=ir_vmovd_extract((ir_v128){{b.b[8*i],b.b[8*i+1],b.b[8*i+2],b.b[8*i+3],0,0,0,0,0,0,0,0,0,0,0,0}});uint64_t v=av*bv;for(unsigned j=0;j<8;j++)r.b[8*i+j]=(unsigned char)(v>>(8*j));}return r;}',
           'static ir_v128 ir_vunpacklo32(ir_v128 a,ir_v128 b){ir_v128 r;for(unsigned i=0;i<4;i++)r.b[i]=a.b[i];for(unsigned i=0;i<4;i++)r.b[4+i]=b.b[i];for(unsigned i=0;i<4;i++)r.b[8+i]=a.b[4+i];for(unsigned i=0;i<4;i++)r.b[12+i]=b.b[4+i];return r;}',
           'static ir_v128 ir_vcmpgt32(ir_v128 a,ir_v128 b){ir_v128 r;for(unsigned i=0;i<4;i++){int32_t av=(int32_t)ir_vmovd_extract((ir_v128){{a.b[4*i],a.b[4*i+1],a.b[4*i+2],a.b[4*i+3],0,0,0,0,0,0,0,0,0,0,0,0}});int32_t bv=(int32_t)ir_vmovd_extract((ir_v128){{b.b[4*i],b.b[4*i+1],b.b[4*i+2],b.b[4*i+3],0,0,0,0,0,0,0,0,0,0,0,0}});uint32_t v=av>bv?UINT32_MAX:0;for(unsigned j=0;j<4;j++)r.b[4*i+j]=(unsigned char)(v>>(8*j));}return r;}',
           'static ir_v128 ir_vpandn(ir_v128 a,ir_v128 b){ir_v128 r;for(unsigned i=0;i<16;i++)r.b[i]=(~a.b[i])&b.b[i];return r;}',
           'static ir_v128 ir_vxor(ir_v128 a,ir_v128 b) { ir_v128 r; for(unsigned i=0;i<16;i++)r.b[i]=a.b[i]^b.b[i]; return r; }',
           'static ir_v128 ir_vand(ir_v128 a,ir_v128 b) { ir_v128 r; for(unsigned i=0;i<16;i++)r.b[i]=a.b[i]&b.b[i]; return r; }',
           'static ir_v128 ir_vor(ir_v128 a,ir_v128 b) { ir_v128 r; for(unsigned i=0;i<16;i++)r.b[i]=a.b[i]|b.b[i]; return r; }',
           'static ir_v128 ir_vunpacklo8(ir_v128 a,ir_v128 b) { ir_v128 r; for(unsigned i=0;i<8;i++){r.b[2*i]=a.b[i];r.b[2*i+1]=b.b[i];} return r; }',
           'static ir_v128 ir_vshuflw(ir_v128 a,unsigned imm) { ir_v128 r=a; for(unsigned i=0;i<4;i++){unsigned j=(imm>>(2*i))&3;for(unsigned k=0;k<2;k++)r.b[2*i+k]=a.b[2*j+k];} return r; }',
           'static ir_v128 ir_vshufd(ir_v128 a,unsigned imm) { ir_v128 r; for(unsigned i=0;i<4;i++){unsigned j=(imm>>(2*i))&3;for(unsigned k=0;k<4;k++)r.b[4*i+k]=a.b[4*j+k];} return r; }']
    if not uses_vector_memory:return [l for l in lines if 'guest_load(' not in l and 'guest_store(' not in l]
    if p.linux_runtime:
        return lines+[
          'static unsigned char *ir_vptr(uint64_t addr,unsigned permission,unsigned alignment,uint64_t pc){if(addr%alignment){fprintf(stderr,"CHIMERA: guest vector alignment fault at PC 0x%llx\\n",(unsigned long long)pc);_exit(125);}return guest_ptr(addr,16,permission,pc);}',
          'static ir_v128 ir_vload(uint64_t addr,unsigned alignment,uint64_t pc){unsigned char *p=ir_vptr(addr,4u,alignment,pc);ir_v128 r;for(unsigned i=0;i<16;i++)r.b[i]=p[i];return r;}',
          'static void ir_vstore(uint64_t addr,ir_v128 value,unsigned alignment,uint64_t pc){unsigned char *p=ir_vptr(addr,2u,alignment,pc);for(unsigned i=0;i<16;i++)p[i]=value.b[i];}']
    # Vector diagnostics mirror the reference memory faults. Guest addresses
    # are offsets into known C arrays, never converted to host pointers.
    lines += [
      'static void ir_vpermission(uint64_t addr,uint64_t pc) { fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx: permission denied at 0x%llx\\n",(unsigned long long)pc,(unsigned long long)addr);_exit(125); }',
      'static unsigned char *ir_vptr(uint64_t addr,unsigned permission,unsigned alignment,uint64_t pc) {',
      '  if (addr%alignment) { fprintf(stderr,"CHIMERA: guest vector alignment fault at PC 0x%llx\\n",(unsigned long long)pc);_exit(125); }',
      '  if (addr>UINT64_MAX-15) { fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx: invalid range %llu+16\\n",(unsigned long long)pc,(unsigned long long)addr);_exit(125); }',
      '  if (addr>=STACK_LO && addr<STACK_HI && 16<=STACK_HI-addr) {',
      '    size_t pos=(size_t)(addr-STACK_LO);',
      '    if (permission==4u) for(unsigned i=0;i<16;i++) if(!stack_defined[pos+i]) { fputs("CHIMERA: undefined synthetic stack read\\n",stderr);_exit(125); }',
      '    if (permission==2u) for(unsigned i=0;i<16;i++) stack_defined[pos+i]=1;',
      '    return stack_bytes+pos;',
      '  }']
    for i,seg in enumerate(p.segments):
        base,length=u64(seg.vaddr),u64(seg.memsz)
        lines.append(f'  if (addr>={base} && addr-{base}<{length} && 16<={length}-(addr-{base})) {{')
        if seg.flags&(PF_R|PF_W):
            lines.append(f'    if (!({seg.flags}u&permission)) ir_vpermission(addr,pc);')
            lines.append(f'    return guest_seg_{i}+(size_t)(addr-{base});')
        else:
            lines.append('    ir_vpermission(addr,pc);')
        lines.append('  }')
    lines += [
      '  fprintf(stderr,"CHIMERA: guest memory fault at PC 0x%llx: unmapped or cross-region access 0x%llx+16\\n",(unsigned long long)pc,(unsigned long long)addr);',
      '  _exit(125);',
      '}',
      'static ir_v128 ir_vload(uint64_t addr,unsigned alignment,uint64_t pc) { unsigned char *p=ir_vptr(addr,4u,alignment,pc); ir_v128 r; for(unsigned i=0;i<16;i++)r.b[i]=p[i]; return r; }',
      'static void ir_vstore(uint64_t addr,ir_v128 value,unsigned alignment,uint64_t pc) { unsigned char *p=ir_vptr(addr,2u,alignment,pc); for(unsigned i=0;i<16;i++)p[i]=value.b[i]; }']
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
    if p.linux_runtime and freestanding:raise ir.InvalidIR('virtual Linux runtime unsupported by freestanding AOT C lowerer')
    vector_mode=ir.has_vector_ir(p)
    if vector_mode and freestanding:raise ir.InvalidIR('v128 freestanding C lowering unsupported')
    if any(type(b.terminator) is ir.Syscall and b.terminator.service=='read' for b in p.blocks):
        raise ir.InvalidIR('virtual stdin read unsupported by AOT C lowerer')
    if freestanding and p.stack is not None and p.stack.initial:
        raise ir.InvalidIR('initialized entry stack not supported by freestanding bridge')
    lines=['/* CHIMERA typed guest IR AOT output */','#include <stdint.h>','#include <stddef.h>','#include <unistd.h>','#include <errno.h>','#include <stdio.h>']
    uses_memory=any(any(type(op) in (ir.Load,ir.Store,ir.Push64,ir.Pop64) for op in b.effects) or type(b.terminator) in (ir.Call,ir.Ret,ir.Syscall,ir.DynamicCall,ir.DynamicRet) for b in p.blocks)
    uses_vector_memory=vector_mode and any(type(op) in (ir.VLoad,ir.VStore,ir.VLoadQ,ir.VStoreQ,ir.VStoreD) for b in p.blocks for op in b.effects)
    uses_memory=uses_memory or uses_vector_memory or p.linux_runtime
    if freestanding:lines=_FREESTANDING_HEADER.splitlines()
    if uses_memory:lines+=runtime_memory_lines(p) if p.linux_runtime else memory_lines(p,freestanding)
    if vector_mode:lines+=vector_lines(p,uses_vector_memory)
    lines+=['static void ir_undefined(void){fputs("CHIMERA: undefined architectural state\\n",stderr);_exit(125);}',
            'static uint64_t ir_ashr(uint64_t x,uint64_t c,unsigned w){ c&=(w-1); uint64_t m=w==64?UINT64_MAX:(UINT64_C(1)<<w)-1; x&=m; if (!c) return x; uint64_t r=x>>c; if(x&(UINT64_C(1)<<(w-1))) r|=(m<<(w-c))&m; return r; }',
            'static unsigned parity8(uint64_t x){ x &= 255; x^=x>>4; x^=x>>2; x^=x>>1; return (unsigned)(!(x&1)); }']
    widths={r.name:r.width for r in p.registers}
    initial={r:(v,d) for r,v,d in p.initial_regs};init_flags=dict(p.initial_flags)
    lines.append('__attribute__((noreturn)) void _start(void) {' if freestanding else 'int main(void) {')
    dynamic=any(type(b.terminator) in (ir.DynamicCall,ir.DynamicRet) for b in p.blocks)
    if dynamic:lines.append('  uint64_t shadow_pc[128], shadow_sp[128], depth=0, budget=0;')
    if p.linux_runtime:lines.append('  uint64_t runtime_steps=0;')
    for name,w in widths.items():
        value,known=initial.get(name,(0,0))
        lines.append(f'  uint64_t r_{name}={u64(value)}, d_{name}={u64(known)};')
    for flag in ir.FLAGS:
        v=init_flags.get(flag);lines.append(f'  unsigned f_{flag}={int(bool(v))}, df_{flag}={int(v is not None)};')
    def vconst(data):return '{{'+','.join(f'0x{x:02x}' for x in data)+'}}'
    if vector_mode:
        init_vectors=dict(p.initial_vectors)
        for decl in p.vector_registers:
            data=init_vectors.get(decl.name)
            lines.append(f'  ir_v128 vr_{decl.name}={vconst(data if data is not None else bytes(16))}; unsigned vd_{decl.name}={int(data is not None)};')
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
    def check_reg(name,field):
        if vector_mode or p.linux_runtime:return f'if ((d_{name}&{u64(field)})!={u64(field)}) {{ fputs("CHIMERA: undefined guest register {name}\\n",stderr);_exit(125); }}'
        return f'if ((d_{name}&{u64(field)})!={u64(field)}) ir_undefined();'
    def vatom(v):return f'vv_{v.id}'
    def vdefine(v,expr):return f'const ir_v128 {vatom(v)} = {expr};'
    for b in sorted(p.blocks,key=lambda b:b.key):
        lines.append(f'{label(b.key)}: {{');body=[];pc=u64(b.key.pc)
        if p.linux_runtime:body.append('if (++runtime_steps>UINT64_C(1000000)) { fputs("CHIMERA: reference execution budget exceeded\\n",stderr);_exit(125); }')
        elif dynamic:body.append('if (++budget>UINT64_C(1000000)) { fputs("CHIMERA: dynamic block budget exceeded\\n",stderr);_exit(125); }')
        for op in b.effects:
            if p.linux_runtime:body.append('if (++runtime_steps>UINT64_C(1000000)) { fputs("CHIMERA: reference execution budget exceeded\\n",stderr);_exit(125); }')
            if type(op) is ir.ReadReg:
                field=ir.mask(op.out.ty)<<op.lsb;body.append(check_reg(op.reg,field))
                body.append(define(op.out,f'(r_{op.reg}>>{op.lsb}) & {u64(ir.mask(op.out.ty))}'))
            elif type(op) is ir.WriteReg:body.extend(write_reg(op.reg,atom(op.src),op.src.ty,op.policy,op.lsb))
            elif type(op) is ir.ReadFlag:
                if vector_mode or p.linux_runtime:body.append(f'if (!df_{op.name}) {{ fputs("CHIMERA: undefined architecture flag {op.name}\\n",stderr);_exit(125); }}')
                else:body.append(f'if (!df_{op.name}) ir_undefined();')
                body.append(define(op.out,f'f_{op.name}'))
            elif type(op) is ir.WriteFlag:
                if op.src is None:body.append(f'df_{op.name}=0;')
                else:body.append(f'f_{op.name}=(unsigned){atom(op.src)}; df_{op.name}=1;')
            elif type(op) is ir.WriteFlagSelect:
                def set_flag(value):
                    if value is None:return f'df_{op.name}=0;'
                    return f'f_{op.name}=(unsigned)({atom(value)}); df_{op.name}=1;'
                body.append(f'if ({atom(op.cond)}) {{ {set_flag(op.yes)} }} else {{ {set_flag(op.no)} }}')
            elif type(op) is ir.MulHigh:
                body.append(define(op.out,f'((unsigned __int128){atom(op.lhs)}*{atom(op.rhs)})>>{op.out.ty}'))
            elif type(op) is ir.Div:
                a,c,h=atom(op.lhs),atom(op.rhs),atom(op.high);w=op.out.ty
                # Divide unsigned magnitudes, including INT128_MIN / -1.
                fault='{ fputs("CHIMERA: guest divide error\\n",stderr);_exit(125); }'
                body.append(define(op.out,'0'))
                body.append(f'{{ unsigned __int128 n=((unsigned __int128)({h})<<{w})|({a}), d={c}; if (!d) {fault}')
                if op.signed:
                    body.append(f'unsigned neg=n>>{2*w-1}, dn=d>>{w-1};')
                    body.append(f'if (neg) n=-n & (~(unsigned __int128)0 >> {128-2*w}); if (dn) d=-d & {u64(ir.mask(w))};')
                    body.append(f'if (n/d > {u64((1<<(w-1))-1)}+(neg^dn)) {fault}')
                    expr='neg ? -(n%d) : n%d' if op.remainder else '(neg^dn) ? -(n/d) : n/d'
                else:
                    body.append(f'if (n/d > {u64(ir.mask(w))}) {fault}')
                    expr='n%d' if op.remainder else 'n/d'
                body.append(f'{vname(op.out)}=({expr}) & {u64(ir.mask(w))}; }}')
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
            elif type(op) is ir.FSLoad:body.append(define(op.out,f'guest_fs_load({u64(op.disp)},{op.out.ty//8},{pc})'))
            elif type(op) is ir.CheckTarget:body.append(f'if ((uint64_t)({atom(op.src)}) != {u64(op.expected)}) {{ fputs("CHIMERA: guest indirect target mismatch\\n",stderr); _exit(125); }}')
            elif type(op) is ir.FSStore:body.append(f'guest_fs_store({u64(op.disp)},{op.src.ty//8},{atom(op.src)},{pc});')
            elif type(op) is ir.Store:body.append(f'guest_store({atom(op.addr)},{op.src.ty//8},{atom(op.src)},{pc});')
            elif type(op) is ir.Push64:
                body.append(check_reg(op.stack_reg,ir.mask(64)));body.append(f'guest_push64(&r_{op.stack_reg},{atom(op.src)},{pc});')
            elif type(op) is ir.Pop64:
                body.append(check_reg(op.stack_reg,ir.mask(64)));body.append(define(op.out,f'guest_pop64(&r_{op.stack_reg},{pc})'))
            elif type(op) is ir.VReadReg:
                body.append(f'if (!vd_{op.reg}) {{ fputs("CHIMERA: undefined guest vector register {op.reg}\\n",stderr);_exit(125); }}')
                body.append(vdefine(op.out,f'vr_{op.reg}'))
            elif type(op) is ir.VWriteReg:
                if op.src is None:body.append(f'vd_{op.reg}=0;')
                else:body.append(f'vr_{op.reg}={vatom(op.src)}; vd_{op.reg}=1;')
            elif type(op) is ir.VConst:body.append(vdefine(op.out,vconst(op.data)))
            elif type(op) is ir.VMovD:body.append(vdefine(op.out,f'ir_vmovd({atom(op.src)})'))
            elif type(op) is ir.VExtractD:body.append(define(op.out,f'ir_vmovd_extract({vatom(op.src)}) & {u64(ir.mask(op.out.ty))}'))
            elif type(op) is ir.VMulUDQ:body.append(vdefine(op.out,f'ir_vmuludq({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VUnpackLo32:body.append(vdefine(op.out,f'ir_vunpacklo32({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VCmpGt32:body.append(vdefine(op.out,f'ir_vcmpgt32({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VPandN:body.append(vdefine(op.out,f'ir_vpandn({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VXor:body.append(vdefine(op.out,f'ir_vxor({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VAnd:body.append(vdefine(op.out,f'ir_vand({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VOr:body.append(vdefine(op.out,f'ir_vor({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VUnpackLo8:body.append(vdefine(op.out,f'ir_vunpacklo8({vatom(op.lhs)},{vatom(op.rhs)})'))
            elif type(op) is ir.VShuffleLo16:body.append(vdefine(op.out,f'ir_vshuflw({vatom(op.src)},{op.imm8}u)'))
            elif type(op) is ir.VShuffle32:body.append(vdefine(op.out,f'ir_vshufd({vatom(op.src)},{op.imm8}u)'))
            elif type(op) is ir.VLoad:body.append(vdefine(op.out,f'ir_vload({atom(op.addr)},{op.alignment}u,{pc})'))
            elif type(op) is ir.VLoadQ:body.append(vdefine(op.out,f'ir_vloadq({atom(op.addr)},{pc})'))
            elif type(op) is ir.VStoreQ:body.append(f'ir_vstoreq({atom(op.addr)},{vatom(op.src)},{pc});')
            elif type(op) is ir.VStoreD:body.append(f'guest_store({atom(op.addr)},4,ir_vmovd_extract({vatom(op.src)}),{pc});')
            elif type(op) is ir.VStore:body.append(f'ir_vstore({atom(op.addr)},{vatom(op.src)},{op.alignment}u,{pc});')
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
            if p.linux_runtime:body.append('if (!depth) { fputs("CHIMERA: dynamic return without call\\n",stderr);_exit(125); }')
            body.append(check_reg(t.stack_reg,ir.mask(64)))
            body.append(f'if (!depth || r_{t.stack_reg}!=shadow_sp[depth-1] || guest_peek64(r_{t.stack_reg},{pc})!=shadow_pc[depth-1]) {{ fputs("CHIMERA: dynamic return continuation mismatch\\n",stderr);_exit(125); }}')
            body.append('switch(shadow_pc[depth-1]) {')
            for dest in t.allowed:body.append(f'case {u64(dest.pc)}: --depth; r_{t.stack_reg}+=UINT64_C(8); goto {label(dest)};')
            body.append('default: fputs("CHIMERA: dynamic return site unsupported\\n",stderr);_exit(125); }')
        elif type(t) is ir.Syscall:
            args=','.join(map(atom,t.args))
            if t.service=='write':expr=f'guest_write({args},{pc})' if p.linux_runtime else f'guest_write({args})'
            elif p.linux_runtime and t.service=='arch_prctl':expr=f'guest_arch_prctl({args},{pc})'
            elif p.linux_runtime and t.service=='set_tid_address':expr=f'guest_set_tid_address({args})'
            elif p.linux_runtime and t.service=='munmap':expr=f'guest_munmap({args})'
            elif p.linux_runtime and t.service=='mmap_anon':expr=f'guest_mmap_anon({args})'
            elif p.linux_runtime and t.service=='sched_getaffinity':
                pid,size,addr=map(atom,t.args)
                expr=f'({pid} || {size}<8 || ({size}&7) ? (uint64_t)-22 : !valid_user({addr},8,2u) ? (uint64_t)-14 : (guest_store({addr},8,1,{pc}),UINT64_C(8)))'
            elif p.linux_runtime and t.service=='futex_wait_private':
                addr,op,expected=map(atom,t.args)
                body.append(f'if ({op}!=128 || ({addr}&3) || guest_load({addr},4,{pc})==(uint32_t){expected}) ir_undefined();')
                expr='(uint64_t)-11'
            elif p.linux_runtime and t.service=='poll_stdio':expr=f'guest_poll_stdio({args},{pc})'
            elif p.linux_runtime and t.service in ('open_denied','ioctl_nontty','writev_stdio'):expr=f'guest_{t.service}({args})'
            else:raise ir.InvalidIR('unsupported AOT syscall service')
            body+=write_reg(t.result_reg,expr,64)
            for name,c in t.set_regs:body+=write_reg(name,atom(c),c.ty)
            for name in t.undef_regs:body.append(f'd_{name}=0;')
            for name in t.undef_flags:body.append(f'df_{name}=0;')
            body.append(f'goto {label(t.next)};')
        elif type(t) is ir.GuestTrap:body.append('fputs("CHIMERA: guest HLT trap\\n",stderr); _exit(125);')
        elif type(t) is ir.UnimplementedTrap:
            # Same message and status as the reference interpreter and native runtime.
            message=f'CHIMERA: unimplemented {t.kind} at guest 0x{t.pc:x}: {t.text}\n'
            literal=''.join(c if 32<=ord(c)<127 else f'\\x{ord(c):02x}' for c in message).replace('\\','\\\\').replace('"','\\"')
            body.append(f'fputs("{literal}",stderr); _exit(124);')
        elif type(t) is ir.Exit:body.append(f'_exit((int)({atom(t.status)} & 255));')
        else:raise ir.InvalidIR('unknown terminator')
        lines.extend('  '+s for s in body);lines.append('}')
    lines.append('}')
    return '\n'.join(lines)+'\n'
