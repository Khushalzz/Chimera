# CHIMERA guest IR v1 (Wave 1 contract)

The full-program path is now **decoded x86-64 → typed guest IR → C → target machine code**. The C lowerer and reference interpreter consume the same admitted IR, independently; neither decodes x86 instructions. The earlier pure-leaf IR API is preserved in `chimera.ir.pure` for the separate JIT proof.

## Stable module boundaries

- `chimera.ir.schema`: immutable `Program`, `Block`, `Key`, `Value`, `Const`, effect and terminator dataclasses; structural validator.
- `chimera.ir.reference.ir_eval(program)`: deterministic reference interpreter and bounded stdout/stderr, result status, steps and fault.
- `chimera.x86_lifter.lift_x86_image(image)`: admission-proven x86 decoder plus typed effect construction; old defined-register and known-syscall worklist retained.
- `chimera.c_lowerer.emit_c(program)`: independent portable C lowering. Runtime checks guard undefined architectural state and bounded memory.
- `chimera.lift.emit_c(image)`: unchanged CLI-facing entry, composes the two passes.
- `chimera.ir.flags` uses the DeepSeek-generated `chimera.bitvector` add/sub reference and independently checked PF/AF.

## Contract

Each block has a guest machine PC and static return context. SSA values have **block-local** IDs and one of integer bit widths 8/16/32/64 or distinct Bool type. Values are defined once; effects explicitly read or write architectural state. Architecture register names/widths are declared per program; initial known-bit masks and flag state are explicit. No cross-block SSA values: register and flag state is the explicit inter-block live interface. Future optimizers may introduce block parameters only via a reviewed version change.

| Effects | Meaning |
|---|---|
| ReadReg/WriteReg | Typed slice and explicit replace, merge or low-bit zero-extend policy. Unknown bits fail on read. |
| ReadFlag/WriteFlag | CF/PF/AF/ZF/SF/OF Bool state, including `None` for undefined. |
| Alu/Cast/BoolNot | Modular typed arithmetic, explicit sign/zero extension/truncation; generic semantic flag outputs. |
| Load/Store | 64-bit guest VA and typed little-endian width; bounded segment and permissions checks. |
| Push64/Pop64 | Checked guest stack semantics, no implicit host stack use. |
| Goto/Branch | Typed control edges; Bool conditions. |
| Call/Ret | Bounded verified return contexts (depth eight), checked guest continuation and stack. |
| Syscall/Exit | Narrow deterministic write shim and exit status; explicit clobbers, no arbitrary syscalls. |

ALU `carry` means unsigned addition carry; `borrow` means unsigned subtraction borrow. x86 CF uses carry or borrow; AArch64 subtraction C is logical NOT of borrow, so future ARM frontend must map it explicitly. PF is even parity of low byte, AF is carry/borrow across bit 3; logical CF/OF clear and AF becomes undefined in the x86 frontend. Only ZF branches are currently admitted by whole-program x86 frontend. Merely defining flags does not claim broader x86 instructions supported.

## Gate and constraints

Schema validates type identity, local SSA definition, widths, register slices, flag names, address types, shape, resource bounds and control edges. This is not a security sandbox or a proof of arbitrary guest semantics. Do not deserialize and execute unknown IR; continue from admitted, user-owned fixtures. Memory has no threads, alias mapping beyond bounded byte ranges, precise OS faults or weak-memory semantics. Reference write deterministically buffers stdout/stderr (full-length write), so differential claims are limited to the tested fixtures. No full ARM guest ELF or native general DBT is implied.

Wave 2 workers should use these field names and semantics without concurrent core changes. Any additions require a small agreed schema evolution before integration. SMT proofs must include relevant flags/definedness and account for live-outs; optimization must not erase observable flags, memory, fault or syscall effects.

## Reviewed Wave 2 extension (v1.1)

`LinkCall` writes the declared 64-bit link register and changes context; `LinkRet` checks the defined link register equals the approved continuation and pops context without touching guest SP. ARM64 maps NZCV into SF/ZF/CF/OF storage, with inverse borrow for subtraction. `Select` has Bool condition and both same-typed already-defined SSA alternatives. `Alu` shl/lshr/ashr are 32/64-bit modulo-width count result operations only; no generic flag outputs. The solver must decline operations it has not independently modeled.
