//! Typed guest IR mirroring `v2/lifter/chimera/ir/schema.py` (contract v1.1).
//!
//! Serialization is a JSON document with tagged effects/terminators so the
//! Python lifter can export lifted programs and the Rust recompiler can ingest
//! them without a hand-written binary bridge.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Scalar type: integer bit width (8/16/32/64) or `bool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ty {
    Bits(u8),
    Bool,
}

impl Ty {
    /// Width in bits for integer types.
    pub fn bits(self) -> Option<u8> {
        match self {
            Ty::Bits(w) => Some(w),
            Ty::Bool => None,
        }
    }

    /// True when this is a valid integer width.
    pub fn is_bits(self) -> bool {
        matches!(self, Ty::Bits(8 | 16 | 32 | 64))
    }
}

impl Serialize for Ty {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Ty::Bits(w) => serializer.serialize_u8(*w),
            Ty::Bool => serializer.serialize_str("bool"),
        }
    }
}

impl<'de> Deserialize<'de> for Ty {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TyVisitor;
        impl<'de> serde::de::Visitor<'de> for TyVisitor {
            type Value = Ty;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("integer width 8/16/32/64 or the string \"bool\"")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Ty, E> {
                match v {
                    8 => Ok(Ty::Bits(8)),
                    16 => Ok(Ty::Bits(16)),
                    32 => Ok(Ty::Bits(32)),
                    64 => Ok(Ty::Bits(64)),
                    other => Err(E::custom(format!("invalid integer width {other}"))),
                }
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Ty, E> {
                if v == "bool" {
                    Ok(Ty::Bool)
                } else {
                    Err(E::custom(format!("invalid type {v:?}")))
                }
            }
        }
        deserializer.deserialize_any(TyVisitor)
    }
}

/// Constant payload: bool or unsigned integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConstValue {
    /// Boolean constant.
    Bool(bool),
    /// Unsigned integer constant (fits in u64; masked to its type width on use).
    Int(u64),
}

/// SSA operand: a typed constant or a block-local SSA value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
pub enum Atom {
    /// Block-local SSA value reference.
    Value {
        /// Value id.
        id: u16,
        /// Value type.
        ty: Ty,
    },
    /// Typed constant.
    Const {
        /// Constant payload.
        value: ConstValue,
        /// Constant type.
        ty: Ty,
    },
}

impl Atom {
    /// Operand type.
    pub fn ty(&self) -> Ty {
        match self {
            Atom::Value { ty, .. } | Atom::Const { ty, .. } => *ty,
        }
    }

    /// Construct a bits-typed constant.
    pub fn int(value: u64, bits: u8) -> Self {
        Atom::Const {
            value: ConstValue::Int(value),
            ty: Ty::Bits(bits),
        }
    }

    /// Construct a bool constant.
    pub fn bool(value: bool) -> Self {
        Atom::Const {
            value: ConstValue::Bool(value),
            ty: Ty::Bool,
        }
    }
}

/// Block-local SSA value definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Value {
    /// Value id (block-local).
    pub id: u16,
    /// Value type.
    pub ty: Ty,
}

/// Vector SSA value definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VValue {
    /// Vector value id.
    pub id: u16,
}

/// Guest block identity: static PC plus bounded return-context stack.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key {
    /// Guest machine PC.
    pub pc: u64,
    /// Static return context (call continuation PCs).
    #[serde(default)]
    pub context: Vec<u64>,
}

/// Register declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegDecl {
    /// Register name.
    pub name: String,
    /// Register width in bits.
    #[serde(default = "default_width")]
    pub width: u8,
}

/// Vector register declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VRegDecl {
    /// Vector register name.
    pub name: String,
}

fn default_width() -> u8 {
    64
}

fn default_one() -> u8 {
    1
}

fn default_policy() -> String {
    "replace".to_string()
}

/// One IR effect. JSON tag is `"op"` in snake_case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Effect {
    /// Read a register slice into an SSA value.
    ReadReg {
        /// Result value.
        out: Value,
        /// Register name.
        reg: String,
        /// Low bit position.
        #[serde(default)]
        lsb: u8,
    },
    /// Write a register slice from an operand.
    WriteReg {
        /// Register name.
        reg: String,
        /// Source operand.
        src: Atom,
        /// `replace`, `merge` or `zero_extend`.
        #[serde(default = "default_policy")]
        policy: String,
        /// Low bit position.
        #[serde(default)]
        lsb: u8,
    },
    /// Read an architectural flag.
    ReadFlag {
        /// Result value.
        out: Value,
        /// Flag name.
        name: String,
    },
    /// Write an architectural flag (`src = None` marks it undefined).
    WriteFlag {
        /// Flag name.
        name: String,
        /// New value, or `null` for undefined.
        #[serde(default)]
        src: Option<Atom>,
    },
    /// Conditionally update a flag value and definedness together.
    WriteFlagSelect {
        name: String,
        cond: Atom,
        yes: Option<Atom>,
        no: Option<Atom>,
    },
    /// Upper half of an unsigned 32- or 64-bit multiplication.
    MulHigh { out: Value, lhs: Atom, rhs: Atom },
    /// Whole high:low division; zero divisor and overflow trap.
    Div {
        out: Value,
        lhs: Atom,
        high: Atom,
        rhs: Atom,
        signed: bool,
        remainder: bool,
    },
    /// Typed arithmetic / logic operation with optional flag outputs.
    Alu {
        /// Result value.
        out: Value,
        /// `add|sub|and|or|xor|mul|shl|lshr|ashr`.
        #[serde(rename = "alu")]
        alu: String,
        /// Left operand.
        lhs: Atom,
        /// Right operand.
        rhs: Atom,
        /// Flag name -> result value pairs.
        #[serde(default)]
        flags: Vec<(String, Value)>,
    },
    /// Width cast (`trunc`, `zext`, `sext`).
    Cast {
        /// Result value.
        out: Value,
        /// Source operand.
        src: Atom,
        /// Cast kind.
        kind: String,
    },
    /// Boolean negation.
    BoolNot {
        /// Result value.
        out: Value,
        /// Source operand.
        src: Atom,
    },
    /// Conditional select.
    Select {
        /// Result value.
        out: Value,
        /// Boolean condition.
        cond: Atom,
        /// Value when true.
        yes: Atom,
        /// Value when false.
        no: Atom,
    },
    /// Little-endian typed load from guest memory.
    Load {
        /// Result value.
        out: Value,
        /// 64-bit guest virtual address operand.
        addr: Atom,
    },
    /// Compare a guest scalar to one admitted static PC (never a dispatch key).
    CheckTarget {
        /// Guest scalar operand.
        src: Atom,
        /// Expected static PC.
        expected: u64,
    },
    /// Thread-local (FS-relative) load.
    FsLoad {
        /// Result value.
        out: Value,
        /// Signed displacement.
        disp: i64,
    },
    /// Thread-local (FS-relative) store.
    FsStore {
        /// Signed displacement.
        disp: i64,
        /// Value to store.
        src: Atom,
    },
    /// Little-endian typed store to guest memory.
    Store {
        /// 64-bit guest virtual address operand.
        addr: Atom,
        /// Source operand (width from its type).
        src: Atom,
    },
    /// Push 64 bits on the synthetic stack named by `stack_reg`.
    Push64 {
        /// Stack-pointer register name.
        stack_reg: String,
        /// Value operand.
        src: Atom,
    },
    /// Pop 64 bits from the synthetic stack.
    Pop64 {
        /// Result value.
        out: Value,
        /// Stack-pointer register name.
        stack_reg: String,
    },
    /// Read a 128-bit vector register.
    VReadReg {
        /// Result value.
        out: VValue,
        /// Vector register name.
        reg: String,
    },
    /// Write (or undefine) a 128-bit vector register.
    VWriteReg {
        /// Vector register name.
        reg: String,
        /// Source value, or `null` for undefined.
        #[serde(default)]
        src: Option<VValue>,
    },
    /// 16-byte vector constant.
    VConst {
        /// Result value.
        out: VValue,
        /// 16 bytes.
        data: Vec<u8>,
    },
    /// Move a 32-bit scalar into the low lane, zeroing the rest.
    VMovD {
        /// Result value.
        out: VValue,
        /// Source operand.
        src: Atom,
    },
    /// Vector bitwise XOR.
    VXor {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Vector bitwise AND.
    VAnd {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Vector bitwise OR.
    VOr {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Interleave low bytes of two vectors.
    VUnpackLo8 {
        /// Result value.
        out: VValue,
        /// Left operand.
        lhs: VValue,
        /// Right operand.
        rhs: VValue,
    },
    /// Shuffle low four 16-bit lanes by imm8.
    VShuffleLo16 {
        /// Result value.
        out: VValue,
        /// Source vector.
        src: VValue,
        /// Lane selector.
        imm8: u8,
    },
    /// Shuffle four 32-bit lanes by imm8.
    VShuffle32 {
        /// Result value.
        out: VValue,
        /// Source vector.
        src: VValue,
        /// Lane selector.
        imm8: u8,
    },
    /// 16-byte vector load.
    VLoad {
        /// Result value.
        out: VValue,
        /// Address operand.
        addr: Atom,
        /// Required alignment (1 or 16).
        #[serde(default = "default_one")]
        alignment: u8,
    },
    /// Low 64-bit vector lane load.
    VLoadQ {
        out: VValue,
        addr: Atom,
    },
    /// Low 64-bit vector lane store.
    VStoreQ {
        addr: Atom,
        src: VValue,
    },
    /// Low 32-bit vector lane store.
    VStoreD {
        addr: Atom,
        src: VValue,
    },
    /// Unsigned multiply of low 32-bit lanes into 64-bit lanes.
    #[serde(rename = "v_mul_udq", alias = "v_mul_u_d_q")]
    VMulUDQ {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Interleave low 32-bit lanes.
    VUnpackLo32 {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Signed 32-bit lane greater-than comparison.
    VCmpGt32 {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Bitwise (~lhs) & rhs.
    #[serde(rename = "v_pandn", alias = "v_pand_n")]
    VPandN {
        out: VValue,
        lhs: VValue,
        rhs: VValue,
    },
    /// Extract low 32-bit vector lane.
    VExtractD {
        out: Value,
        src: VValue,
    },
    /// 16-byte vector store.
    VStore {
        /// Address operand.
        addr: Atom,
        /// Source vector.
        src: VValue,
        /// Required alignment (1 or 16).
        #[serde(default = "default_one")]
        alignment: u8,
    },
    /// 80-bit x87 extended operation over `(se, m)` pairs (see `F80_SIGNATURES`
    /// in the Python schema). `rm` operands are the x87 RC field.
    F80 {
        /// Operation name.
        #[serde(rename = "f80")]
        op: String,
        /// Result values, in signature order.
        outs: Vec<Value>,
        /// Operands, in signature order.
        ins: Vec<Atom>,
    },
}

/// Block terminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Terminator {
    /// Unconditional jump.
    Goto {
        /// Target block.
        target: Key,
    },
    /// Conditional jump on a bool operand.
    Branch {
        /// Boolean condition operand.
        cond: Atom,
        /// Target when true.
        yes: Key,
        /// Target when false.
        no: Key,
    },
    /// Static call: pushes `return_pc` on the synthetic stack and jumps.
    Call {
        /// Target block.
        target: Key,
        /// Return continuation PC.
        return_pc: u64,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Static return: checks continuation and pops.
    Ret {
        /// Target block.
        target: Key,
        /// Expected continuation PC.
        expected: u64,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Link-register call (AArch64 style).
    LinkCall {
        /// Target block.
        target: Key,
        /// Return continuation PC.
        return_pc: u64,
        /// Link register name.
        link_reg: String,
    },
    /// Link-register return.
    LinkRet {
        /// Target block.
        target: Key,
        /// Expected continuation PC.
        expected: u64,
        /// Link register name.
        link_reg: String,
    },
    /// Dynamic call: bounded shadow-stack call.
    DynamicCall {
        /// Target block.
        target: Key,
        /// Continuation block.
        continuation: Key,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Dynamic return over a bounded allowed continuation set.
    DynamicRet {
        /// Allowed continuation keys.
        allowed: Vec<Key>,
        /// Stack-pointer register.
        stack_reg: String,
    },
    /// Modeled Linux service call.
    Syscall {
        /// Service name.
        service: String,
        /// 64-bit argument operands.
        args: Vec<Atom>,
        /// Result register.
        result_reg: String,
        /// Next block.
        next: Key,
        /// Additional register writes.
        #[serde(default)]
        set_regs: Vec<(String, Atom)>,
        /// Registers made undefined.
        #[serde(default)]
        undef_regs: Vec<String>,
        /// Flags made undefined.
        #[serde(default)]
        undef_flags: Vec<String>,
    },
    /// Program exit with status (masked to 8 bits).
    Exit {
        /// Exit status operand.
        status: Atom,
    },
    /// Modeled user-mode HLT trap.
    GuestTrap,
    /// Opt-in trap for an instruction or service this model lacks. Structurally
    /// distinct from `GuestTrap`; exits 124 instead of 125.
    UnimplementedTrap {
        /// `instruction` or `service`.
        kind: String,
        /// Guest PC of the missing instruction or service.
        pc: u64,
        /// Human-readable description, e.g. `fld xword ptr [rbp - 0x90]`.
        text: String,
    },
}

/// A memory segment image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    /// Guest virtual address.
    pub vaddr: u64,
    /// Backing bytes.
    #[serde(default)]
    pub data: Vec<u8>,
    /// Virtual size.
    pub memsz: u64,
    /// Permission bits (PF_R=4, PF_W=2, PF_X=1).
    pub flags: u8,
}

/// Synthetic guest stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stack {
    /// Base address (lowest).
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
    /// Initialized tail bytes placed at the top of the stack.
    #[serde(default)]
    pub initial: Vec<u8>,
}

impl Stack {
    /// Top (exclusive) address.
    pub fn top(&self) -> u64 {
        self.base + self.size
    }
}

/// One IR basic block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Block identity.
    pub key: Key,
    /// Effect sequence (block-local SSA).
    pub effects: Vec<Effect>,
    /// Terminator.
    pub terminator: Terminator,
}

/// Runtime x86-64 process stack, with optional validated ELF program header table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEntry {
    /// Guest PHDR address, entry size and entry count.
    pub phdr: Option<(u64, u64, u64)>,
}

/// A whole-guest IR program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    /// Declared scalar registers.
    pub registers: Vec<RegDecl>,
    /// Initial register values `(name, value, defined_mask)`.
    #[serde(default)]
    pub initial_regs: Vec<(String, u64, u64)>,
    /// Initial flag values `(name, Option<bool>)`.
    #[serde(default)]
    pub initial_flags: Vec<(String, Option<bool>)>,
    /// Mapped segments.
    #[serde(default)]
    pub segments: Vec<Segment>,
    /// Optional synthetic stack.
    #[serde(default)]
    pub stack: Option<Stack>,
    /// Entry block key.
    pub entry: Key,
    /// Blocks.
    pub blocks: Vec<Block>,
    /// Declared vector registers.
    #[serde(default)]
    pub vector_registers: Vec<VRegDecl>,
    /// Initial vector state `(name, Option<16 bytes>)`.
    #[serde(default)]
    pub initial_vectors: Vec<(String, Option<Vec<u8>>)>,
    /// Explicit Linux synthetic-service opt-in.
    #[serde(default)]
    pub linux_runtime: bool,
    /// Native loader constructs the guest stack from host arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_entry: Option<ProcessEntry>,
    /// Read-only host directories a guest may open; absolute, normalized, fixed
    /// at translation time. Empty means no file access.
    #[serde(default)]
    pub permitted_dirs: Vec<String>,
}

impl Program {
    /// Parse a program from JSON text.
    pub fn from_json(text: &str) -> Result<Program, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Serialize a program to JSON text.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// ALU operations admitted by the IR contract.
pub const ALU_OPS: [&str; 9] = ["add", "sub", "and", "or", "xor", "mul", "shl", "lshr", "ashr"];

/// Flag outputs an ALU op may produce (matching `ALU_FLAGS` in the Python schema).
pub fn alu_flag_allowed(op: &str, flag: &str) -> bool {
    let common = matches!(flag, "zero" | "sign" | "parity");
    match op {
        "add" | "sub" => common || matches!(flag, "carry" | "borrow" | "overflow" | "aux"),
        "and" | "or" | "xor" => common,
        "mul" | "shl" | "lshr" | "ashr" => false,
        _ => false,
    }
}
