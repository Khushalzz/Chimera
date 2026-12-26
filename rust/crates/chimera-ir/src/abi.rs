//! Calling-convention descriptors shared by lifters, ABI adapters and codegen.
//!
//! These are data-only descriptions of the source and target ABIs. Lifters use
//! them to model entry state and call boundaries; codegen uses them for
//! register allocation and stack-frame rules.

/// A calling convention description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallingConvention {
    /// Human-readable ABI name.
    pub name: &'static str,
    /// Integer argument registers in order.
    pub int_args: &'static [&'static str],
    /// Integer return register.
    pub return_reg: &'static str,
    /// Callee-saved registers.
    pub callee_saved: &'static [&'static str],
    /// Caller-saved (scratch) registers.
    pub caller_saved: &'static [&'static str],
    /// Required stack alignment at a call boundary, in bytes.
    pub stack_alignment: u32,
    /// Outgoing argument home/shadow space reserved by the caller, in bytes.
    pub shadow_space: u32,
    /// Red zone below the stack pointer available to leaf functions, in bytes.
    pub red_zone: u32,
    /// Link register when the ISA stores the return address in a register.
    pub link_reg: Option<&'static str>,
}

/// System V AMD64 (Linux x86-64) process and function ABI.
pub const SYSV_X86_64: CallingConvention = CallingConvention {
    name: "sysv-amd64",
    int_args: &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
    return_reg: "rax",
    callee_saved: &["rbx", "rbp", "r12", "r13", "r14", "r15"],
    caller_saved: &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
    stack_alignment: 16,
    shadow_space: 0,
    red_zone: 128,
    link_reg: None,
};

/// Microsoft x64 (Windows x86-64) ABI: RCX/RDX/R8/R9 args, 32-byte shadow space.
pub const WIN64_X86_64: CallingConvention = CallingConvention {
    name: "win64-amd64",
    int_args: &["rcx", "rdx", "r8", "r9"],
    return_reg: "rax",
    callee_saved: &["rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"],
    caller_saved: &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
    stack_alignment: 16,
    shadow_space: 32,
    red_zone: 0,
    link_reg: None,
};

/// Arm Architecture Procedure Call Standard for AArch64 (Linux/Android).
pub const AAPCS64: CallingConvention = CallingConvention {
    name: "aapcs64",
    int_args: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
    return_reg: "x0",
    callee_saved: &["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"],
    caller_saved: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18"],
    stack_alignment: 16,
    shadow_space: 0,
    red_zone: 0,
    link_reg: Some("x30"),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conventions_are_consistent() {
        assert_eq!(WIN64_X86_64.shadow_space, 32);
        assert_eq!(SYSV_X86_64.red_zone, 128);
        assert_eq!(AAPCS64.link_reg, Some("x30"));
        for cc in [SYSV_X86_64, WIN64_X86_64, AAPCS64] {
            assert_eq!(cc.stack_alignment % 16, 0);
            assert!(cc.int_args.contains(&cc.return_reg) || cc.return_reg == "rax" || cc.return_reg == "x0");
        }
    }
}
