//! Architectural state model shared by the Rust recompiler stages.
//!
//! Mirrors the semantics of the Python reference interpreter
//! (`v2/lifter/chimera/ir/reference.py`): register values carry a defined-bit
//! mask, flags are `Option<bool>`, guest memory is bounded with permissions,
//! the synthetic stack tracks defined bytes, and every violation is an explicit
//! [`Fault`].

use std::collections::BTreeMap;
use std::fmt;

/// x86-64 architectural flag names in canonical order.
pub const FLAG_NAMES: [&str; 6] = ["CF", "PF", "AF", "ZF", "SF", "OF"];

/// One architectural flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Flag {
    Cf,
    Pf,
    Af,
    Zf,
    Sf,
    Of,
}

impl Flag {
    /// Canonical name (`"CF"`, `"PF"`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Flag::Cf => "CF",
            Flag::Pf => "PF",
            Flag::Af => "AF",
            Flag::Zf => "ZF",
            Flag::Sf => "SF",
            Flag::Of => "OF",
        }
    }

    /// Parse a flag name.
    pub fn parse(name: &str) -> Option<Flag> {
        match name {
            "CF" => Some(Flag::Cf),
            "PF" => Some(Flag::Pf),
            "AF" => Some(Flag::Af),
            "ZF" => Some(Flag::Zf),
            "SF" => Some(Flag::Sf),
            "OF" => Some(Flag::Of),
            _ => None,
        }
    }
}

impl fmt::Display for Flag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Flag state; `None` means architecturally undefined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    cf: Option<bool>,
    pf: Option<bool>,
    af: Option<bool>,
    zf: Option<bool>,
    sf: Option<bool>,
    of: Option<bool>,
}

impl Flags {
    /// All flags undefined.
    pub fn undefined() -> Self {
        Self::default()
    }

    /// Read a flag; `None` when undefined.
    pub fn get(&self, flag: Flag) -> Option<bool> {
        match flag {
            Flag::Cf => self.cf,
            Flag::Pf => self.pf,
            Flag::Af => self.af,
            Flag::Zf => self.zf,
            Flag::Sf => self.sf,
            Flag::Of => self.of,
        }
    }

    /// Write a flag; `None` marks it undefined.
    pub fn set(&mut self, flag: Flag, value: Option<bool>) {
        match flag {
            Flag::Cf => self.cf = value,
            Flag::Pf => self.pf = value,
            Flag::Af => self.af = value,
            Flag::Zf => self.zf = value,
            Flag::Sf => self.sf = value,
            Flag::Of => self.of = value,
        }
    }
}

/// Register write policy, matching the IR contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePolicy {
    /// Full-width replace; requires `lsb == 0` and `bits == register width`.
    Replace,
    /// Write the slice `[lsb, lsb+bits)` and preserve all other bits.
    Merge,
    /// Write the low `bits` and mark the full register defined (upper bits zero).
    ZeroExtend,
}

/// One architectural register slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegSlot {
    /// Architectural width in bits (8/16/32/64).
    pub width: u8,
    /// Current value (bits above `width` are zero).
    pub value: u64,
    /// Bitmask of defined bits (within `width`).
    pub defined: u64,
}

/// Memory protection bits (match the lifter's `PF_*` constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPerms(pub u8);

/// Execute permission bit.
pub const PF_X: u8 = 1;
/// Write permission bit.
pub const PF_W: u8 = 2;
/// Read permission bit.
pub const PF_R: u8 = 4;

impl MemoryPerms {
    /// Readable?
    pub fn readable(self) -> bool {
        self.0 & PF_R != 0
    }
    /// Writable?
    pub fn writable(self) -> bool {
        self.0 & PF_W != 0
    }
    /// Executable?
    pub fn executable(self) -> bool {
        self.0 & PF_X != 0
    }
}

/// Explicit fault taxonomy for every recompiler stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// Read of a register slice whose bits are not fully defined.
    UndefinedRegister(String),
    /// Read of an undefined architectural flag.
    UndefinedFlag(String),
    /// Guest memory violation at a block PC.
    Memory { pc: u64, message: String },
    /// Read of a synthetic stack byte that was never written.
    UndefinedStackRead,
    /// Synthetic stack pointer out of bounds.
    StackBounds,
    /// Static return continuation mismatch.
    ReturnContinuationMismatch,
    /// Dynamic return continuation mismatch.
    DynamicReturnMismatch,
    /// Dynamic call stack depth limit exceeded.
    DynamicDepth,
    /// `CheckTarget` singleton target mismatch.
    IndirectTargetMismatch,
    /// Step budget exceeded.
    BudgetExceeded,
    /// Output byte budget exceeded.
    OutputBudget,
    /// Modeled guest HLT trap.
    GuestTrap,
    /// An admitted-by-opt-in instruction or service was reached (exit 124).
    Unimplemented {
        /// `instruction` or `service`.
        kind: String,
        /// Guest PC.
        pc: u64,
        /// Description of the missing instruction or service.
        text: String,
    },
    /// DIV/IDIV zero divisor or quotient overflow.
    DivisionFault,
    /// Feature explicitly unsupported by this stage.
    Unsupported(String),
    /// Malformed or invalid IR.
    InvalidIr(String),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::UndefinedRegister(name) => write!(f, "undefined guest register {name}"),
            Fault::UndefinedFlag(name) => write!(f, "undefined architecture flag {name}"),
            Fault::Memory { pc, message } => {
                write!(f, "guest memory fault at PC 0x{pc:x}: {message}")
            }
            Fault::UndefinedStackRead => write!(f, "undefined synthetic stack read"),
            Fault::StackBounds => write!(f, "synthetic stack bounds fault"),
            Fault::ReturnContinuationMismatch => write!(f, "return continuation mismatch"),
            Fault::DynamicReturnMismatch => {
                write!(f, "dynamic return continuation mismatch")
            }
            Fault::DynamicDepth => write!(f, "dynamic call depth limit"),
            Fault::IndirectTargetMismatch => write!(f, "guest indirect target mismatch"),
            Fault::BudgetExceeded => write!(f, "reference execution budget exceeded"),
            Fault::OutputBudget => write!(f, "reference output budget exceeded"),
            Fault::GuestTrap => write!(f, "guest HLT trap"),
            Fault::Unimplemented { kind, pc, text } => {
                write!(f, "unimplemented {kind} at guest 0x{pc:x}: {text}")
            }
            Fault::DivisionFault => write!(f, "guest divide error"),
            Fault::Unsupported(what) => write!(f, "unsupported {what}"),
            Fault::InvalidIr(message) => write!(f, "invalid IR: {message}"),
        }
    }
}

impl std::error::Error for Fault {}

/// A bounded guest memory region.
#[derive(Debug, Clone)]
pub struct Region {
    /// Guest virtual base address.
    pub vaddr: u64,
    /// Guest virtual size in bytes.
    pub memsz: u64,
    /// Permissions.
    pub perms: MemoryPerms,
    /// Backing bytes (length <= memsz; the remainder reads as zero).
    pub data: Vec<u8>,
}

/// Bounded synthetic stack description.
#[derive(Debug, Clone)]
pub struct StackDef {
    base: u64,
    size: u64,
    defined: Vec<bool>,
}

/// Bounded guest memory with permission checks and synthetic-stack definedness.
#[derive(Debug, Clone)]
pub struct GuestMemory {
    regions: Vec<Region>,
    stack: Option<StackDef>,
    total_size: u64,
}

/// Maximum total guest memory budget, matching the IR schema (`MAX_MEM`).
pub const MAX_MEM: u64 = 64 * 1024 * 1024;

impl GuestMemory {
    /// Build guest memory from program segments and an optional stack.
    ///
    /// Enforces: non-overlap, total budget, no writable+executable region, and
    /// `len(data) <= memsz`.
    pub fn new(
        segments: &[(u64, u64, u8, Vec<u8>)],
        stack: Option<(u64, u64)>,
    ) -> Result<Self, Fault> {
        let mut regions = Vec::new();
        let mut extents: Vec<(u64, u64)> = Vec::new();
        let mut total: u64 = 0;
        for (vaddr, memsz, flags, data) in segments {
            if *memsz == 0 || memsz > &(u64::MAX - vaddr) {
                return Err(Fault::InvalidIr("invalid segment extent".into()));
            }
            if data.len() as u64 > *memsz {
                return Err(Fault::InvalidIr("segment data exceeds memsz".into()));
            }
            let perms = MemoryPerms(*flags);
            if perms.writable() && perms.executable() {
                return Err(Fault::InvalidIr(
                    "writable executable mapping unsupported".into(),
                ));
            }
            extents.push((*vaddr, vaddr + memsz));
            total += memsz;
            regions.push(Region {
                vaddr: *vaddr,
                memsz: *memsz,
                perms,
                data: data.clone(),
            });
        }
        let stack_def = match stack {
            Some((base, size)) => {
                if size == 0 || size > u64::MAX - base {
                    return Err(Fault::InvalidIr("invalid stack".into()));
                }
                extents.push((base, base + size));
                total += size;
                // The synthetic stack is an RW region; definedness is tracked separately.
                regions.push(Region {
                    vaddr: base,
                    memsz: size,
                    perms: MemoryPerms(PF_R | PF_W),
                    data: Vec::new(),
                });
                Some(StackDef {
                    base,
                    size,
                    defined: vec![false; size as usize],
                })
            }
            None => None,
        };
        extents.sort_unstable();
        if extents.windows(2).any(|w| w[1].0 < w[0].1) {
            return Err(Fault::InvalidIr("memory overlap".into()));
        }
        if total > MAX_MEM {
            return Err(Fault::InvalidIr("memory budget exceeded".into()));
        }
        Ok(Self {
            regions,
            stack: stack_def,
            total_size: total,
        })
    }

    /// Total mapped bytes.
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    fn region_for(&self, addr: u64, len: u64) -> Result<&Region, String> {
        if len == 0 {
            return Err("zero-length access".into());
        }
        let end = addr.checked_add(len).ok_or_else(|| "address overflow".to_string())?;
        for region in &self.regions {
            let rend = region.vaddr + region.memsz;
            if addr >= region.vaddr && end <= rend {
                return Ok(region);
            }
        }
        Err(format!("unmapped guest address 0x{addr:x}+{len}"))
    }

    fn stack_offset(&self, addr: u64, len: u64) -> Option<usize> {
        let stack = self.stack.as_ref()?;
        let top = stack.base + stack.size;
        if addr >= stack.base && addr < top && len <= top - addr {
            Some((addr - stack.base) as usize)
        } else {
            None
        }
    }

    /// Read `len` bytes at `addr`, checking permissions and synthetic stack definedness.
    pub fn read(&self, addr: u64, len: u64, pc: u64) -> Result<Vec<u8>, Fault> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let region = self
            .region_for(addr, len)
            .map_err(|message| Fault::Memory { pc, message })?;
        if !region.perms.readable() {
            return Err(Fault::Memory {
                pc,
                message: format!("guest read from non-readable region at 0x{addr:x}"),
            });
        }
        let mut out = vec![0u8; len as usize];
        let offset = (addr - region.vaddr) as usize;
        let avail = region.data.len().saturating_sub(offset);
        let copy = avail.min(len as usize);
        if copy > 0 {
            out[..copy].copy_from_slice(&region.data[offset..offset + copy]);
        }
        if let Some(i) = self.stack_offset(addr, len) {
            let stack = self.stack.as_ref().expect("stack_offset implies stack");
            if stack.defined[i..i + len as usize].iter().any(|d| !d) {
                return Err(Fault::UndefinedStackRead);
            }
        }
        Ok(out)
    }

    /// Write `data` at `addr`, checking permissions; marks synthetic stack bytes defined.
    pub fn write(&mut self, addr: u64, data: &[u8], pc: u64) -> Result<(), Fault> {
        if data.is_empty() {
            return Ok(());
        }
        let len = data.len() as u64;
        let idx = self
            .regions
            .iter()
            .position(|region| {
                let rend = region.vaddr + region.memsz;
                addr >= region.vaddr && addr.checked_add(len).is_some_and(|end| end <= rend)
            })
            .ok_or_else(|| Fault::Memory {
                pc,
                message: format!("unmapped guest address 0x{addr:x}+{len}"),
            })?;
        if !self.regions[idx].perms.writable() {
            return Err(Fault::Memory {
                pc,
                message: format!("guest write to read-only region at 0x{addr:x}"),
            });
        }
        let region = &mut self.regions[idx];
        let offset = (addr - region.vaddr) as usize;
        if offset + data.len() > region.data.len() {
            region.data.resize(offset + data.len(), 0);
        }
        region.data[offset..offset + data.len()].copy_from_slice(data);
        if let Some(i) = self.stack_offset(addr, len) {
            let stack = self.stack.as_mut().expect("stack_offset implies stack");
            for byte in &mut stack.defined[i..i + data.len()] {
                *byte = true;
            }
        }
        Ok(())
    }

    /// Read a little-endian unsigned integer of `size` bytes (1/2/4/8).
    pub fn read_le(&self, addr: u64, size: usize, pc: u64) -> Result<u64, Fault> {
        let bytes = self.read(addr, size as u64, pc)?;
        let mut buf = [0u8; 8];
        buf[..size].copy_from_slice(&bytes);
        Ok(u64::from_le_bytes(buf))
    }

    /// Write a little-endian unsigned integer of `size` bytes (1/2/4/8).
    pub fn write_le(&mut self, addr: u64, size: usize, value: u64, pc: u64) -> Result<(), Fault> {
        let bytes = value.to_le_bytes();
        self.write(addr, &bytes[..size], pc)
    }

    /// Initialize the top of the synthetic stack (marks those bytes defined).
    pub fn init_stack_top(&mut self, initial: &[u8], pc: u64) -> Result<(), Fault> {
        let stack = self.stack.as_ref().ok_or_else(|| Fault::InvalidIr("no stack".into()))?;
        if initial.is_empty() {
            return Ok(());
        }
        let size = initial.len() as u64;
        if size > stack.size {
            return Err(Fault::InvalidIr("initial stack payload exceeds stack".into()));
        }
        let addr = stack.base + stack.size - size;
        self.write(addr, initial, pc)
    }
}

/// Complete architectural state for executing one IR program.
#[derive(Debug, Clone)]
pub struct ArchState {
    /// Declared registers in declaration order (name -> slot).
    pub regs: BTreeMap<String, RegSlot>,
    /// Flag state.
    pub flags: Flags,
    /// Bounded guest memory.
    pub memory: GuestMemory,
    /// Dynamic call shadow stack: (continuation pc, stack pointer at call).
    pub shadow: Vec<(u64, u64)>,
}

impl ArchState {
    /// Construct state from declarations and initial values.
    pub fn new(
        registers: &[(String, u8)],
        initial_regs: &[(String, u64, u64)],
        initial_flags: &[(String, Option<bool>)],
        memory: GuestMemory,
    ) -> Self {
        let mut regs = BTreeMap::new();
        for (name, width) in registers {
            regs.insert(
                name.clone(),
                RegSlot {
                    width: *width,
                    value: 0,
                    defined: 0,
                },
            );
        }
        for (name, value, defined) in initial_regs {
            if let Some(slot) = regs.get_mut(name) {
                let width_mask = mask(slot.width);
                slot.value = value & width_mask;
                slot.defined = defined & width_mask;
            }
        }
        let mut flags = Flags::undefined();
        for (name, value) in initial_flags {
            if let Some(flag) = Flag::parse(name) {
                flags.set(flag, *value);
            }
        }
        Self {
            regs,
            flags,
            memory,
            shadow: Vec::new(),
        }
    }

    /// Register width in bits.
    pub fn width_of(&self, name: &str) -> Result<u8, Fault> {
        self.regs
            .get(name)
            .map(|slot| slot.width)
            .ok_or_else(|| Fault::InvalidIr(format!("undeclared register {name}")))
    }

    /// Read a register slice; all bits of the slice must be defined.
    pub fn read_reg(&self, name: &str, lsb: u8, bits: u8) -> Result<u64, Fault> {
        let slot = self
            .regs
            .get(name)
            .ok_or_else(|| Fault::InvalidIr(format!("undeclared register {name}")))?;
        let field = mask(bits).checked_shl(lsb as u32).unwrap_or(0);
        if slot.defined & field != field {
            return Err(Fault::UndefinedRegister(name.to_string()));
        }
        Ok((slot.value >> lsb) & mask(bits))
    }

    /// Write a register slice under `policy`.
    pub fn write_reg(
        &mut self,
        name: &str,
        value: u64,
        bits: u8,
        policy: WritePolicy,
        lsb: u8,
    ) -> Result<(), Fault> {
        let slot = self
            .regs
            .get_mut(name)
            .ok_or_else(|| Fault::InvalidIr(format!("undeclared register {name}")))?;
        let full = mask(slot.width);
        let value = value & mask(bits);
        match policy {
            WritePolicy::Replace | WritePolicy::ZeroExtend => {
                slot.value = value;
                slot.defined = full;
            }
            WritePolicy::Merge => {
                let field = mask(bits) << lsb;
                slot.value = ((slot.value & !field) | (value << lsb)) & full;
                slot.defined = (slot.defined | field) & full;
            }
        }
        Ok(())
    }

    /// Mark a register's defined bits as undefined (value zeroed).
    pub fn undefine_reg(&mut self, name: &str) -> Result<(), Fault> {
        let slot = self
            .regs
            .get_mut(name)
            .ok_or_else(|| Fault::InvalidIr(format!("undeclared register {name}")))?;
        slot.value = 0;
        slot.defined = 0;
        Ok(())
    }

    /// Read a flag, failing when undefined.
    pub fn read_flag(&self, flag: Flag) -> Result<bool, Fault> {
        self.flags
            .get(flag)
            .ok_or_else(|| Fault::UndefinedFlag(flag.name().to_string()))
    }

    /// Write (or undefine) a flag.
    pub fn write_flag(&mut self, flag: Flag, value: Option<bool>) {
        self.flags.set(flag, value);
    }

    /// Push a 64-bit value onto the synthetic stack named by `stack_reg`.
    pub fn push64(&mut self, stack_reg: &str, value: u64, pc: u64) -> Result<(), Fault> {
        let sp = self.read_reg(stack_reg, 0, 64)?;
        let (base, top) = self.stack_bounds()?;
        if sp < base + 8 || sp > top {
            return Err(Fault::StackBounds);
        }
        self.memory.write_le(sp - 8, 8, value, pc)?;
        self.write_reg(stack_reg, sp - 8, 64, WritePolicy::Replace, 0)
    }

    /// Peek the 64-bit value at the synthetic stack pointer.
    pub fn peek64(&self, stack_reg: &str, pc: u64) -> Result<u64, Fault> {
        let sp = self.read_reg(stack_reg, 0, 64)?;
        let (base, top) = self.stack_bounds()?;
        if sp < base || sp > top - 8 {
            return Err(Fault::StackBounds);
        }
        self.memory.read_le(sp, 8, pc)
    }

    /// Pop a 64-bit value, advancing the stack pointer.
    pub fn pop64(&mut self, stack_reg: &str, pc: u64) -> Result<u64, Fault> {
        let value = self.peek64(stack_reg, pc)?;
        let sp = self.read_reg(stack_reg, 0, 64)?;
        self.write_reg(stack_reg, sp + 8, 64, WritePolicy::Replace, 0)?;
        Ok(value)
    }

    fn stack_bounds(&self) -> Result<(u64, u64), Fault> {
        // Stack bounds are recoverable from the memory model only through the
        // synthetic stack definition; callers validate via push/peek.
        self.memory
            .stack_bounds()
            .ok_or(Fault::StackBounds)
    }
}

impl GuestMemory {
    /// Synthetic stack `(base, top)` if present.
    pub fn stack_bounds(&self) -> Option<(u64, u64)> {
        self.stack
            .as_ref()
            .map(|stack| (stack.base, stack.base + stack.size))
    }
}

/// Bitmask for a width in bits (8/16/32/64).
pub const fn mask(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_register_policies() {
        let mem = GuestMemory::new(&[], None).unwrap();
        let mut state = ArchState::new(
            &[("rax".to_string(), 64)],
            &[("rax".to_string(), 0x1122_3344_5566_7788, mask(64))],
            &[],
            mem,
        );
        // merge low 16 bits
        state
            .write_reg("rax", 0xAAAA, 16, WritePolicy::Merge, 0)
            .unwrap();
        assert_eq!(state.read_reg("rax", 0, 64).unwrap(), 0x1122_3344_5566_AAAA);
        // zero-extend marks full register defined and clears upper bits
        state
            .write_reg("rax", 0xBB, 8, WritePolicy::ZeroExtend, 0)
            .unwrap();
        assert_eq!(state.read_reg("rax", 0, 64).unwrap(), 0xBB);
        assert_eq!(state.read_reg("rax", 0, 32).unwrap(), 0xBB);
    }

    #[test]
    fn undefined_bits_fault_on_read() {
        let mem = GuestMemory::new(&[], None).unwrap();
        let mut state = ArchState::new(
            &[("rbx".to_string(), 64)],
            &[("rbx".to_string(), 0, 0xFF)],
            &[],
            mem,
        );
        assert_eq!(state.read_reg("rbx", 0, 8).unwrap(), 0);
        assert!(matches!(
            state.read_reg("rbx", 0, 16),
            Err(Fault::UndefinedRegister(_))
        ));
        // merging the upper byte makes the full 16-bit slice defined
        state.write_reg("rbx", 0x7, 8, WritePolicy::Merge, 8).unwrap();
        assert_eq!(state.read_reg("rbx", 0, 16).unwrap(), 0x700);
    }

    #[test]
    fn memory_permissions_and_stack_definedness() {
        let mut mem = GuestMemory::new(
            &[
                (0x1000, 0x1000, PF_R, vec![0xAA; 16]),
                (0x2000, 0x1000, PF_R | PF_W, vec![]),
            ],
            Some((0x7000_0000, 0x1000)),
        )
        .unwrap();
        assert_eq!(mem.read_le(0x1000, 1, 0).unwrap(), 0xAA);
        assert!(matches!(
            mem.write_le(0x1000, 1, 0, 0),
            Err(Fault::Memory { .. })
        ));
        mem.write_le(0x2000, 8, 0x1234, 0).unwrap();
        assert_eq!(mem.read_le(0x2000, 8, 0).unwrap(), 0x1234);
        assert!(matches!(
            mem.read_le(0x3000, 8, 0),
            Err(Fault::Memory { .. })
        ));
        // stack bytes undefined until written
        assert!(matches!(mem.read_le(0x7000_0FF8, 8, 0), Err(Fault::UndefinedStackRead)));
        mem.write_le(0x7000_0FF8, 8, 42, 0).unwrap();
        assert_eq!(mem.read_le(0x7000_0FF8, 8, 0).unwrap(), 42);
    }

    #[test]
    fn flags_undefined_is_first_class() {
        let mut flags = Flags::undefined();
        assert_eq!(flags.get(Flag::Zf), None);
        flags.set(Flag::Zf, Some(true));
        assert_eq!(flags.get(Flag::Zf), Some(true));
        flags.set(Flag::Zf, None);
        assert_eq!(flags.get(Flag::Zf), None);
    }
}
