## Milestone: bounded memory, stack, calls/returns, per-instruction validation

### Data and APIs
```c
#define MEM_CAP (16u<<20)
#define STACK_SZ (64u<<10)
#define MAX_REGIONS 8
#define MAX_CALL_DEPTH 1024
typedef struct { uint64_t va,len; uint8_t *host; uint8_t perm; } Region;
typedef struct { Region r[MAX_REGIONS]; unsigned n;
                 uint64_t stack_lo,stack_hi; } GuestMem;
typedef enum { OK, TRAP_MEM, TRAP_PERM, TRAP_PC, TRAP_STACK,
               TRAP_RET, TRAP_ZF, TRAP_STATE, TRAP_DEPTH } Status;
typedef struct { uint64_t r[16],rip; uint8_t zf,zf_known; } GuestState;
typedef struct { GuestMem *mem; uint64_t entry; uint32_t max_depth;
                 ShadowFrame *shadow; uint32_t depth; } ExecCtx;
```
Regions map disjoint guest VA ranges into one bounded slab: non-executable `PT_LOAD` bytes/BSS plus a 64 KiB stack at canonical high VA. Total mapping is capped at `MEM_CAP`; text may be read-only mapped for RIP-relative/write fidelity. Initial `rsp=stack_hi`, 16-byte aligned. Reject overflow, overlap, noncanonical stack, or a stack write below `stack_lo`.

```c
Status grow_read(GuestMem*,uint64_t,void*,unsigned);
Status grow_write(GuestMem*,uint64_t,const void*,unsigned);
Status grow_push64(ExecCtx*,uint64_t);
Status grow_pop64(ExecCtx*,uint64_t*);
Status exec_image(const Image*,ExecCtx*,GuestState*);
```
Every access first proves the entire range lies in one region with the required permission; no host pointer escapes. Syscall `write` buffers use the same checked reader. Failed operations do not partially mutate state.

### Calls and instruction metadata
Decode reachable code with a worklist: entry, direct jump/branch targets, and `call rel32` targets. Reject indirect/far calls, `ret imm`, targets not at decoded starts, and overlapping instruction boundaries. Each boundary gets:
```c
typedef enum { MOV,XOR,ADD,SUB,CMP,BRA,JMP,LEA,CALL,RET,SYSCALL,EXIT } Kind;
typedef struct { uint64_t va,next,target; uint8_t len; Kind kind;
                 uint16_t wrote_regs; uint8_t zf_effect; // preserve/set/consume
                 uint8_t allow_mem,allow_stack; } InsnMeta;
```
`CALL` checks `rsp-8>=stack_lo`, target and return-site boundaries, and `depth<max_depth`; then writes return VA, decrements RSP, advances the shadow stack, and jumps. `RET` checks the shadow top equals the popped guest word and is a decoded return site; otherwise `TRAP_RET`. Both preserve flags and all GPRs except RSP. These checks precede any write.

### Instruction-level validation
Checked builds wrap every lifted instruction with `validate_pre(meta,&s)` and `validate_post(old,meta,&s)`. Pre checks: RIP equals `meta.va`; RSP lies in the stack region; consumed ZF is known. Post checks: RIP equals expected fallthrough/target (using pre-state ZF for branches, shadow target for ret); only `wrote_regs` changed; ZF/ZF-known changes match `zf_effect`; CALL/RET changed only RSP by ∓8 and depth by ±1; other instructions preserve RSP. Failure traps before the next instruction. Keep instrumentation enabled until all cleanup passes; then make it optional (`CHIMERA_VALIDATE=0`) without removing metadata.

### Modification order
1. Add `GuestMem`, region loader, checked read/write/push/pop, stack allocation and syscall-buffer conversion.
2. Extend decoder/metadata and reachable-target worklist; keep existing ISA behavior.
3. Emit direct CALL/RET with shadow frames and checked stack access.
4. Insert pre/post validation and corruption diagnostics.
5. Add differential fixtures and rejection/fuzz tests; only then allow validation to be compiled out.

### Ten exact benign differential cases
Each is a stripped static x86-64 executable run against the original and all three translations; compare status and stdout byte-for-byte.

1. Leaf call: `call leaf; xor edi,edi; exit(60)` with `leaf: ret` → status 0, no output.
2. Return value: `call f; mov edi,eax; exit`, `f: mov eax,7; ret` → status 7.
3. Three-level chain `f→g→h`; `h: ret`, `f` returns 13 → status 13.
4. Recursive sum: start `edi=5`; `sum: cmp edi,0; je base; sub edi,1; call sum; add eax,1; ret; base: xor eax,eax; ret` → status 5.
5. Branch skips a call: `xor edi,edi; cmp edi,0; je skip; call bad; skip: mov edi,42; exit` → status 42.
6. Flags across call: `cmp eax,eax; call leaf; je taken`, where `leaf` contains only `mov`/`lea`/`ret`; taken exits 6 → status 6.
7. Data mapping/write: RIP-relative `lea rsi,[msg]; write(1,msg,6); exit(0)` with `msg="hello\n"` → stdout exactly `hello\n`, status 0.
8. Stack movement: `_start: sub rsp,32; call leaf; add rsp,32; exit(11)` → status 11.
9. Repeated calls: `mov eax,0; call inc; call inc; mov edi,eax; exit`, `inc: add eax,1; ret` → status 2.
10. Depth stress: case 4 with initial `edi=255` → status 255 and 256 return frames.

### Stop conditions
Stop and fix rather than widen scope if any of these hold: any checked instruction fails on a benign fixture; a bad VA/length, stack underflow, depth overflow, forged/mismatched return, undecoded target, unknown-ZF branch, or unauthorized state delta reaches the next instruction or host fault; a translated result differs from original on any case; any existing fixture/unit test regresses; or any unchecked host pointer path remains. Complete only when all ten match on x86-64, AArch64, and RISC-V, boundary/fuzz negatives trap cleanly, and the original nine fixtures plus ten unit tests still pass.