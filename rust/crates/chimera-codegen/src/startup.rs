//! Construct a bounded x86-64 entry stack. No host pointer enters guest state.
use super::{Emitter, Program};
use chimera_ir::ir::ProcessEntry;

pub(super) fn emit(
    e: &mut Emitter,
    p: &Program,
    entry: &ProcessEntry,
    android: bool,
) -> Result<(), String> {
    let s = p.stack.as_ref().ok_or("missing entry stack")?;
    let rsp = e.reg("rsp")?;
    if !p.linux_runtime
        || s.size != 65536
        || s.base % 16 != 0
        || s.base.checked_add(s.size).is_none()
        || !s.initial.is_empty()
        || p.initial_regs.iter().any(|r| r.0 == "rsp")
    {
        return Err("invalid process stack".into());
    }
    let mut aux = vec![(6, 4096), (9, p.entry.pc)];
    if let Some((address, stride, count)) = entry.phdr {
        if stride != 56
            || !(1..=256).contains(&count)
            || address == 0
            || !p.segments.iter().any(|seg| {
                seg.flags & 4 != 0
                    && address
                        .checked_sub(seg.vaddr)
                        .and_then(|off| off.checked_add(stride * count))
                        .is_some_and(|end| end <= seg.data.len() as u64)
            })
        {
            return Err("invalid guest PHDR range".into());
        }
        aux.extend([(3, address), (4, stride), (5, count)]);
    }
    // x19/x29 hold argc/argv. Linux enters at _start, Bionic calls main.
    if !android {
        e.line("ldr x19, [sp]\nadd x29, sp, #8");
    }
    e.imm(10, s.base);
    // x9 is the descending byte offset. Scratch holds bounded guest pointers.
    e.line(
        "cbz x19, .fault
cmp x19, #128
b.hi .fault
adrp x11, .stack
add x11, x11, :lo12:.stack
mov x9, #65536
mov x12, #0
mov x13, #16384
.argv_next:
ldr x14, [x29, x12, lsl #3]
cbz x14, .fault
mov x15, #0
.argv_scan:
cbz x13, .fault
sub x13, x13, #1
ldrb w16, [x14, x15]
add x15, x15, #1
cbnz w16, .argv_scan
sub x9, x9, x15
add x16, x10, x9
str x16, [x21, x12, lsl #3]
add x16, x11, x9
.argv_copy:
ldrb w17, [x14], #1
strb w17, [x16], #1
cbnz w17, .argv_copy
add x12, x12, #1
cmp x12, x19
b.lo .argv_next
sub x9, x9, #16
add x0, x11, x9
mov x1, #16
mov x2, #0
mov x8, #278
svc #0
cmp x0, #16
b.ne .fault
add x14, x10, x9",
    );
    // argc, argv[], NULL, empty envp, aux pairs including RANDOM/EXECFN/NULL.
    e.imm(12, (3 + 2 * (aux.len() as u64 + 3)) * 8);
    e.line(
        "sub x9, x9, x12
sub x9, x9, x19, lsl #3
and x9, x9, #-16
add x12, x10, x9
mov x13, #-1",
    );
    e.line(format!(
        "str x12, [x20, #{rsp}]\nstr x13, [x20, #{}]",
        rsp + 8
    ));
    e.line(
        "add x12, x11, x9
str x19, [x12], #8
mov x13, #0
.argv_ptr:
ldr x15, [x21, x13, lsl #3]
str x15, [x12], #8
add x13, x13, #1
cmp x13, x19
b.lo .argv_ptr
stp xzr, xzr, [x12], #16",
    );
    for (tag, value) in aux {
        e.imm(13, tag);
        e.imm(15, value);
        e.line("stp x13, x15, [x12], #16");
    }
    e.line(
        "mov x13, #25
stp x13, x14, [x12], #16
mov x13, #31
ldr x15, [x21]
stp x13, x15, [x12], #16
stp xzr, xzr, [x12]
adrp x12, .stack_defined
add x12, x12, :lo12:.stack_defined
mov w13, #1
.argv_defined:
strb w13, [x12, x9]
add x9, x9, #1
cmp x9, #65536
b.lo .argv_defined",
    );
    Ok(())
}
