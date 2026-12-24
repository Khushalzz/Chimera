# Narrow Linux x86-64 process-entry register profile

The optional `lift_x86_image(..., linux_entry=True)` and
`lift_x86_process` entry wrapper model the Linux x86-64 kernel ELF
loader, not universal System V or arbitrary function-entry state.

Linux v6.12's architecture-specific
[elf_common_init](https://github.com/torvalds/linux/blob/v6.12/arch/x86/include/asm/elf.h#L144-L157)
explicitly clears RBX, RCX, RDX, RSI, RDI, RBP, and R8–R15;
the [ELF loader](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c#L1243-L1259)
invokes this initialization before process start. The generic
[x86-64 psABI stack state](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/master/x86-64-ABI/low-level-sys-info.tex)
does not make the same general GPR guarantee. The model deliberately
leaves RAX and arithmetic flags undefined and initializes only the
documented 14 zero GPRs plus the synthetic stack pointer. The strict
legacy lifter and dynamic-call default are unchanged.

The assembly fixture directly checks those registers in native Linux,
the reference evaluator, emitted native C and optional DBT.
No TLS, extra syscalls, dynamic linker, libc or arbitrary guest execution
support is implied. Musl's startup uses the stack and later initializes
TLS, requiring a separate bounded loader/memory/runtime contract.
