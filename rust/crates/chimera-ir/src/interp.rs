//! Deterministic bounded reference interpreter for the Rust IR.
//!
//! Mirrors the observable semantics of `v2/lifter/chimera/ir/reference.py` for
//! scalar IR so Rust codegen and optimizers can be differentially checked
//! against it and against the Python oracle. Unsupported features (vector IR,
//! virtual TLS, extended Linux runtime services) fail explicitly rather than
//! approximating.

use std::collections::{BTreeMap, HashMap};

use crate::ir::{Atom, ConstValue, Effect, Key, Program, Terminator, Ty, VValue};
use crate::state::{mask, ArchState, Fault, Flag, GuestMemory, WritePolicy};

/// Evaluation limits.
#[derive(Debug, Clone)]
pub struct EvalOptions {
    /// Maximum number of executed steps (blocks + effects).
    pub max_steps: u64,
    /// Maximum combined stdout+stderr bytes.
    pub output_limit: usize,
    /// Optional deterministic stdin buffer for `read` services.
    pub stdin: Option<Vec<u8>>,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            max_steps: 1_000_000,
            output_limit: 4 * 1024 * 1024,
            stdin: None,
        }
    }
}

/// Evaluation result, matching the Python `EvalResult` shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalResult {
    /// Exit status (0-255), or 125 on fault.
    pub status: u8,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
    /// Executed steps.
    pub steps: u64,
    /// Fault message when execution stopped abnormally.
    pub fault: Option<String>,
}

struct Frame {
    temps: HashMap<u16, u64>,
    vtemps: HashMap<u16, [u8; 16]>,
    key: Key,
}

/// Execute a validated program deterministically.
pub fn evaluate(program: &Program, options: &EvalOptions) -> Result<EvalResult, Fault> {
    if program.process_entry.is_some() {
        return Err(Fault::Unsupported("materialize runtime argv before interpretation".into()));
    }
    let registers: Vec<(String, u8)> = program
        .registers
        .iter()
        .map(|r| (r.name.clone(), r.width))
        .collect();
    let segments: Vec<(u64, u64, u8, Vec<u8>)> = program
        .segments
        .iter()
        .map(|s| (s.vaddr, s.memsz, s.flags, s.data.clone()))
        .collect();
    let stack = program.stack.as_ref().map(|s| (s.base, s.size));
    let mut memory = GuestMemory::new(&segments, stack)?;
    if let Some(stack) = &program.stack {
        memory.init_stack_top(&stack.initial, program.entry.pc)?;
    }
    let mut state = ArchState::new(
        &registers,
        &program.initial_regs,
        &program.initial_flags,
        memory,
    );
    let blocks: BTreeMap<Key, usize> = program
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.key.clone(), i))
        .collect();
    if !blocks.contains_key(&program.entry) {
        return Err(Fault::InvalidIr("entry block missing".into()));
    }
    let mut vectors: HashMap<String, Option<[u8; 16]>> = HashMap::new();
    for decl in &program.vector_registers {
        vectors.insert(decl.name.clone(), None);
    }
    for (name, data) in &program.initial_vectors {
        if let Some(bytes) = data {
            if bytes.len() != 16 {
                return Err(Fault::InvalidIr("initial vector must be 16 bytes".into()));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(bytes);
            vectors.insert(name.clone(), Some(arr));
        }
    }
    let mut stdin_cursor = 0usize;
    let stdin_buf = options.stdin.clone().unwrap_or_default();
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let mut steps: u64 = 0;
    let mut key = program.entry.clone();

    let result = (|| -> Result<u8, Fault> {
        loop {
            steps += 1;
            if steps > options.max_steps {
                return Err(Fault::BudgetExceeded);
            }
            let bidx = *blocks
                .get(&key)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown block key pc=0x{:x}", key.pc)))?;
            let block = &program.blocks[bidx];
            let mut frame = Frame {
                temps: HashMap::new(),
                vtemps: HashMap::new(),
                key: key.clone(),
            };
            for effect in &block.effects {
                steps += 1;
                if steps > options.max_steps {
                    return Err(Fault::BudgetExceeded);
                }
                apply_effect(
                    effect,
                    &mut state,
                    &mut frame,
                    &mut vectors,
                    program,
                    &mut out,
                    &mut err,
                    options,
                    &stdin_buf,
                    &mut stdin_cursor,
                )?;
            }
            let term = &block.terminator;
            match term {
                Terminator::Goto { target } => key = target.clone(),
                Terminator::Branch { cond, yes, no } => {
                    key = if truthy(atom(cond, &frame)?) {
                        yes.clone()
                    } else {
                        no.clone()
                    };
                }
                Terminator::Call {
                    target,
                    return_pc,
                    stack_reg,
                } => {
                    state.push64(stack_reg, *return_pc, key.pc)?;
                    key = target.clone();
                }
                Terminator::Ret {
                    target,
                    expected,
                    stack_reg,
                } => {
                    let top = state.peek64(stack_reg, key.pc)?;
                    if top != *expected {
                        return Err(Fault::ReturnContinuationMismatch);
                    }
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    state.write_reg(stack_reg, sp + 8, 64, WritePolicy::Replace, 0)?;
                    key = target.clone();
                }
                Terminator::LinkCall {
                    target,
                    return_pc,
                    link_reg,
                } => {
                    state.write_reg(link_reg, *return_pc, 64, WritePolicy::Replace, 0)?;
                    key = target.clone();
                }
                Terminator::LinkRet {
                    target,
                    expected,
                    link_reg,
                } => {
                    if state.read_reg(link_reg, 0, 64)? != *expected {
                        return Err(Fault::ReturnContinuationMismatch);
                    }
                    key = target.clone();
                }
                Terminator::DynamicCall {
                    target,
                    continuation,
                    stack_reg,
                } => {
                    if state.shadow.len() >= 128 {
                        return Err(Fault::DynamicDepth);
                    }
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    state.push64(stack_reg, continuation.pc, key.pc)?;
                    state.shadow.push((continuation.pc, sp));
                    key = target.clone();
                }
                Terminator::DynamicRet { allowed, stack_reg } => {
                    let Some(&(target_pc, sp_saved)) = state.shadow.last() else {
                        return Err(Fault::DynamicReturnMismatch);
                    };
                    let sp = state.read_reg(stack_reg, 0, 64)?;
                    let top = state.peek64(stack_reg, key.pc)?;
                    let allowed_match = allowed.iter().any(|k| k.pc == target_pc);
                    if !allowed_match || sp != sp_saved || top != target_pc {
                        return Err(Fault::DynamicReturnMismatch);
                    }
                    state.write_reg(stack_reg, sp + 8, 64, WritePolicy::Replace, 0)?;
                    state.shadow.pop();
                    key = allowed
                        .iter()
                        .find(|k| k.pc == target_pc)
                        .cloned()
                        .ok_or(Fault::DynamicReturnMismatch)?;
                }
                Terminator::Exit { status } => {
                    let v = atom(status, &frame)?;
                    return Ok((v & 0xff) as u8);
                }
                Terminator::GuestTrap => return Err(Fault::GuestTrap),
                Terminator::UnimplementedTrap { kind, pc, text } => {
                    return Err(Fault::Unimplemented {
                        kind: kind.clone(),
                        pc: *pc,
                        text: text.clone(),
                    })
                }
                Terminator::Syscall {
                    service,
                    args,
                    result_reg,
                    next,
                    set_regs,
                    undef_regs,
                    undef_flags,
                } => {
                    let mut vals = Vec::with_capacity(args.len());
                    for a in args {
                        vals.push(atom(a, &frame)?);
                    }
                    let result: u64 = match service.as_str() {
                        "write" => {
                            if vals.len() != 3 {
                                return Err(Fault::InvalidIr("write takes 3 args".into()));
                            }
                            let (fd, addr, count) = (vals[0], vals[1], vals[2]);
                            if fd != 1 && fd != 2 {
                                return Err(Fault::Unsupported(
                                    "only stdout/stderr supported by write shim".into(),
                                ));
                            }
                            let remaining = options
                                .output_limit
                                .saturating_sub(out.len() + err.len()) as u64;
                            if count > remaining {
                                return Err(Fault::OutputBudget);
                            }
                            let data = state.memory.read(addr, count, key.pc)?;
                            if fd == 1 {
                                out.extend_from_slice(&data);
                            } else {
                                err.extend_from_slice(&data);
                            }
                            count
                        }
                        "read" => {
                            if vals.len() != 3 {
                                return Err(Fault::InvalidIr("read takes 3 args".into()));
                            }
                            let (fd, addr, count) = (vals[0], vals[1], vals[2]);
                            if fd != 0 {
                                return Err(Fault::Unsupported("only stdin supported by read shim".into()));
                            }
                            let remaining = (stdin_buf.len() - stdin_cursor).min(count as usize);
                            let chunk: Vec<u8> = stdin_buf[stdin_cursor..stdin_cursor + remaining].to_vec();
                            state.memory.write(addr, &chunk, key.pc)?;
                            stdin_cursor += remaining;
                            remaining as u64
                        }
                        other => {
                            return Err(Fault::Unsupported(format!(
                                "linux runtime syscall service {other:?}"
                            )));
                        }
                    };
                    let width = state.width_of(result_reg)?;
                    state.write_reg(result_reg, result, width, WritePolicy::Replace, 0)?;
                    for (name, c) in set_regs {
                        let ConstValue::Int(value) = const_value(c)? else {
                            return Err(Fault::InvalidIr("set_regs requires integer constants".into()));
                        };
                        let width = state.width_of(name)?;
                        state.write_reg(name, value, width, WritePolicy::Replace, 0)?;
                    }
                    for name in undef_regs {
                        state.undefine_reg(name)?;
                    }
                    for flag_name in undef_flags {
                        let flag = Flag::parse(flag_name)
                            .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {flag_name}")))?;
                        state.write_flag(flag, None);
                    }
                    key = next.clone();
                }
            }
        }
    })();

    match result {
        Ok(status) => Ok(EvalResult {
            status,
            stdout: out,
            stderr: err,
            steps,
            fault: None,
        }),
        Err(fault) => {
            let message = fault.to_string();
            err.extend_from_slice(format!("CHIMERA: {message}\n").as_bytes());
            // An unimplemented instruction or service is never reported as a guest fault.
            let status = match fault {
                Fault::Unimplemented { .. } => 124,
                _ => 125,
            };
            Ok(EvalResult {
                status,
                stdout: out,
                stderr: err,
                steps,
                fault: Some(message),
            })
        }
    }
}

fn truthy(value: u64) -> bool {
    value != 0
}

fn atom(a: &Atom, frame: &Frame) -> Result<u64, Fault> {
    match a {
        Atom::Const { value, ty } => match (value, ty) {
            (ConstValue::Bool(b), Ty::Bool) => Ok(u64::from(*b)),
            (ConstValue::Int(v), Ty::Bits(w)) => Ok(v & mask(*w)),
            _ => Err(Fault::InvalidIr("constant/type mismatch".into())),
        },
        Atom::Value { id, .. } => frame
            .temps
            .get(id)
            .copied()
            .ok_or_else(|| Fault::InvalidIr(format!("undefined SSA value {id}"))),
    }
}

fn const_value(a: &Atom) -> Result<ConstValue, Fault> {
    match a {
        Atom::Const { value, .. } => Ok(*value),
        _ => Err(Fault::InvalidIr("expected constant".into())),
    }
}

fn vatom(v: &VValue, frame: &Frame) -> Result<[u8; 16], Fault> {
    frame
        .vtemps
        .get(&v.id)
        .copied()
        .ok_or_else(|| Fault::InvalidIr(format!("undefined vector SSA value {}", v.id)))
}

fn bits_of(ty: Ty) -> Result<u8, Fault> {
    ty.bits()
        .filter(|w| matches!(w, 8 | 16 | 32 | 64))
        .ok_or_else(|| Fault::InvalidIr("expected integer type".into()))
}

/// Full x86-style flag results for an ALU operation, mirroring Python `alu_flags`.
pub fn alu_flags(op: &str, width: u8, lhs: u64, rhs: u64) -> Result<(u64, BTreeMap<&'static str, bool>), Fault> {
    let m = mask(width);
    let a = lhs & m;
    let b = rhs & m;
    let mut flags: BTreeMap<&'static str, bool> = BTreeMap::new();
    let parity = |r: u64| ((r & 0xFF).count_ones() % 2) == 0;
    let sign_bit = 1u64 << (width - 1);
    match op {
        "mul" => return Ok(((a.wrapping_mul(b)) & m, flags)),
        "shl" | "lshr" | "ashr" => {
            if width != 32 && width != 64 {
                return Err(Fault::InvalidIr("unsupported shift width".into()));
            }
            let n = (b & (width as u64 - 1)) as u32;
            let r = match op {
                "shl" => a.wrapping_shl(n) & m,
                "lshr" => a >> n,
                _ => {
                    let shift = 64 - width;
                    let signed = ((a << shift) as i64) >> shift;
                    ((signed >> n) as u64) & m
                }
            };
            return Ok((r, flags));
        }
        "add" | "sub" | "and" | "or" | "xor" => {
            let r = match op {
                "add" => (a + b) & m,
                "sub" => a.wrapping_sub(b) & m,
                "and" => a & b,
                "or" => a | b,
                _ => a ^ b,
            };
            flags.insert("zero", r == 0);
            flags.insert("sign", r & sign_bit != 0);
            flags.insert("parity", parity(r));
            match op {
                "add" => {
                    let carry = (a as u128 + b as u128) > m as u128;
                    let overflow = ((a ^ r) & (b ^ r) & sign_bit) != 0;
                    let aux = ((a & 0xF) + (b & 0xF)) > 0xF;
                    flags.insert("carry", carry);
                    flags.insert("overflow", overflow);
                    flags.insert("aux", aux);
                }
                "sub" => {
                    let borrow = a < b;
                    let overflow = ((a ^ b) & (a ^ r) & sign_bit) != 0;
                    let aux = (a & 0xF) < (b & 0xF);
                    flags.insert("borrow", borrow);
                    flags.insert("overflow", overflow);
                    flags.insert("aux", aux);
                }
                _ => {
                    flags.insert("carry", false);
                    flags.insert("overflow", false);
                }
            }
            Ok((r, flags))
        }
        other => Err(Fault::InvalidIr(format!("invalid ALU op {other}"))),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_effect(
    effect: &Effect,
    state: &mut ArchState,
    frame: &mut Frame,
    vectors: &mut HashMap<String, Option<[u8; 16]>>,
    program: &Program,
    out: &mut Vec<u8>,
    err: &mut Vec<u8>,
    options: &EvalOptions,
    stdin_buf: &[u8],
    stdin_cursor: &mut usize,
) -> Result<(), Fault> {
    let pc = frame.key.pc;
    match effect {
        Effect::ReadReg { out: v, reg, lsb } => {
            let bits = bits_of(v.ty)?;
            let value = state.read_reg(reg, *lsb, bits)?;
            frame.temps.insert(v.id, value);
        }
        Effect::WriteReg {
            reg,
            src,
            policy,
            lsb,
        } => {
            let bits = bits_of(src.ty())?;
            let value = atom(src, frame)?;
            let policy = match policy.as_str() {
                "replace" => WritePolicy::Replace,
                "merge" => WritePolicy::Merge,
                "zero_extend" => WritePolicy::ZeroExtend,
                other => return Err(Fault::InvalidIr(format!("bad register write policy {other}"))),
            };
            state.write_reg(reg, value, bits, policy, *lsb)?;
        }
        Effect::ReadFlag { out: v, name } => {
            let flag = Flag::parse(name)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {name}")))?;
            let value = state.read_flag(flag)?;
            frame.temps.insert(v.id, u64::from(value));
        }
        Effect::WriteFlag { name, src } => {
            let flag = Flag::parse(name)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {name}")))?;
            let value = match src {
                None => None,
                Some(a) => Some(truthy(atom(a, frame)?)),
            };
            state.write_flag(flag, value);
        }
        Effect::WriteFlagSelect {
            name,
            cond,
            yes,
            no,
        } => {
            let flag = Flag::parse(name)
                .ok_or_else(|| Fault::InvalidIr(format!("unknown flag {name}")))?;
            let selected = if truthy(atom(cond, frame)?) { yes } else { no };
            let value = match selected {
                None => None,
                Some(a) => Some(truthy(atom(a, frame)?)),
            };
            state.write_flag(flag, value);
        }
        Effect::MulHigh { out, lhs, rhs } => {
            let w = bits_of(out.ty)?;
            if !matches!(w, 32 | 64) || lhs.ty() != out.ty || rhs.ty() != out.ty {
                return Err(Fault::InvalidIr("invalid MUL high width".into()));
            }
            let product = u128::from(atom(lhs, frame)?) * u128::from(atom(rhs, frame)?);
            frame.temps.insert(out.id, (product >> w) as u64);
        }
        Effect::Div {
            out,
            lhs,
            high,
            rhs,
            signed,
            remainder,
        } => {
            let width = bits_of(out.ty)?;
            if !matches!(width, 16 | 32 | 64) {
                return Err(Fault::InvalidIr("invalid DIV width".into()));
            }
            if [lhs, high, rhs].iter().any(|a| a.ty() != out.ty) {
                return Err(Fault::InvalidIr("DIV operand width mismatch".into()));
            }
            let raw = (u128::from(atom(high, frame)?) << width) | u128::from(atom(lhs, frame)?);
            let d = u128::from(atom(rhs, frame)?);
            let result = if *signed {
                let extend = |x: u128, n: u8| ((x << (128 - n)) as i128) >> (128 - n);
                let a = extend(raw, 2 * width);
                let b = extend(d, width);
                let q = a.checked_div(b).ok_or(Fault::DivisionFault)?;
                let bound = 1i128 << (width - 1);
                if !(-bound..bound).contains(&q) {
                    return Err(Fault::DivisionFault);
                }
                (if *remainder { a % b } else { q }) as u64
            } else {
                let q = raw.checked_div(d).ok_or(Fault::DivisionFault)?;
                if q > u128::from(mask(width)) {
                    return Err(Fault::DivisionFault);
                }
                (if *remainder { raw % d } else { q }) as u64
            };
            frame.temps.insert(out.id, result & mask(width));
        }
        Effect::Alu {
            out: v,
            alu: op,
            lhs,
            rhs,
            flags,
        } => {
            let width = bits_of(v.ty)?;
            let (value, produced) = alu_flags(op, width, atom(lhs, frame)?, atom(rhs, frame)?)?;
            frame.temps.insert(v.id, value & mask(width));
            for (kind, dst) in flags {
                let flag_value = produced
                    .get(kind.as_str())
                    .ok_or_else(|| Fault::InvalidIr(format!("ALU op {op} does not produce flag {kind}")))?;
                frame.temps.insert(dst.id, u64::from(*flag_value));
            }
        }
        Effect::Cast { out: v, src, kind } => {
            let old = bits_of(src.ty())?;
            let new = bits_of(v.ty)?;
            let raw = atom(src, frame)?;
            let value = match kind.as_str() {
                "trunc" => raw & mask(new),
                "zext" => raw & mask(new),
                "sext" => {
                    let shift = 64 - old;
                    let signed = ((raw << shift) as i64) >> shift;
                    (signed as u64) & mask(new)
                }
                other => return Err(Fault::InvalidIr(format!("bad cast kind {other}"))),
            };
            frame.temps.insert(v.id, value);
        }
        Effect::BoolNot { out: v, src } => {
            let value = !truthy(atom(src, frame)?);
            frame.temps.insert(v.id, u64::from(value));
        }
        Effect::Select {
            out: v,
            cond,
            yes,
            no,
        } => {
            let value = if truthy(atom(cond, frame)?) {
                atom(yes, frame)?
            } else {
                atom(no, frame)?
            };
            frame.temps.insert(v.id, value);
        }
        Effect::Load { out: v, addr } => {
            let width = bits_of(v.ty)?;
            let value = state.memory.read_le(atom(addr, frame)?, (width / 8) as usize, pc)?;
            frame.temps.insert(v.id, value);
        }
        Effect::CheckTarget { src, expected } => {
            if atom(src, frame)? != *expected {
                return Err(Fault::IndirectTargetMismatch);
            }
        }
        Effect::FsLoad { .. } => {
            return Err(Fault::Unsupported("FSLoad (virtual TLS)".into()));
        }
        Effect::Store { addr, src } => {
            let width = bits_of(src.ty())?;
            state
                .memory
                .write_le(atom(addr, frame)?, (width / 8) as usize, atom(src, frame)?, pc)?;
        }
        Effect::Push64 { stack_reg, src } => {
            state.push64(stack_reg, atom(src, frame)?, pc)?;
        }
        Effect::Pop64 { out: v, stack_reg } => {
            let value = state.pop64(stack_reg, pc)?;
            frame.temps.insert(v.id, value);
        }
        Effect::VReadReg { out: v, reg } => {
            let data = vectors
                .get(reg)
                .copied()
                .flatten()
                .ok_or_else(|| Fault::InvalidIr(format!("undefined guest vector register {reg}")))?;
            frame.vtemps.insert(v.id, data);
        }
        Effect::VWriteReg { reg, src } => {
            let value = match src {
                None => None,
                Some(v) => Some(vatom(v, frame)?),
            };
            vectors.insert(reg.clone(), value);
        }
        Effect::VConst { out: v, data } => {
            if data.len() != 16 {
                return Err(Fault::InvalidIr("v128 constant requires 16 bytes".into()));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(data);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VMovD { out: v, src } => {
            let width = bits_of(src.ty())?;
            if !matches!(width, 32 | 64) {
                return Err(Fault::InvalidIr("MOVD/Q source width".into()));
            }
            let value = atom(src, frame)? & mask(width);
            let mut arr = [0u8; 16];
            arr[..8].copy_from_slice(&value.to_le_bytes());
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VXor { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i] ^ b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VAnd { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i] & b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VOr { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 {
                arr[i] = a[i] | b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VUnpackLo8 { out: v, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..8 {
                arr[2 * i] = a[i];
                arr[2 * i + 1] = b[i];
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VShuffleLo16 { out: v, src, imm8 } => {
            let data = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let lane = ((imm8 >> (2 * i)) & 3) as usize;
                arr[2 * i] = data[2 * lane];
                arr[2 * i + 1] = data[2 * lane + 1];
            }
            arr[8..].copy_from_slice(&data[8..]);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VShuffle32 { out: v, src, imm8 } => {
            let data = vatom(src, frame)?;
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let lane = ((imm8 >> (2 * i)) & 3) as usize;
                arr[4 * i..4 * i + 4].copy_from_slice(&data[4 * lane..4 * lane + 4]);
            }
            frame.vtemps.insert(v.id, arr);
        }
        Effect::VLoad {
            out: v,
            addr,
            alignment,
        } => {
            let address = atom(addr, frame)?;
            if address % (*alignment as u64) != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: format!("guest vector alignment fault at PC 0x{pc:x}"),
                });
            }
            let bytes = state.memory.read(address, 16, pc)?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&bytes);
            frame.vtemps.insert(v.id, arr);
        }
        Effect::FsStore { .. } => {
            return Err(Fault::Unsupported(
                "virtual TLS stores require the Linux runtime interpreter".into(),
            ));
        }
        Effect::VMulUDQ { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in [0, 8] {
                let av = u32::from_le_bytes(a[i..i+4].try_into().unwrap()) as u64;
                let bv = u32::from_le_bytes(b[i..i+4].try_into().unwrap()) as u64;
                arr[i..i+8].copy_from_slice(&(av*bv).to_le_bytes());
            }
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VUnpackLo32 { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            arr[..4].copy_from_slice(&a[..4]); arr[4..8].copy_from_slice(&b[..4]);
            arr[8..12].copy_from_slice(&a[4..8]); arr[12..16].copy_from_slice(&b[4..8]);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VCmpGt32 { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..4 {
                let av = i32::from_le_bytes(a[4*i..4*i+4].try_into().unwrap());
                let bv = i32::from_le_bytes(b[4*i..4*i+4].try_into().unwrap());
                arr[4*i..4*i+4].copy_from_slice(&if av > bv { [0xff;4] } else { [0;4] });
            }
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VPandN { out, lhs, rhs } => {
            let (a, b) = (vatom(lhs, frame)?, vatom(rhs, frame)?);
            let mut arr = [0u8; 16];
            for i in 0..16 { arr[i] = (!a[i]) & b[i]; }
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VExtractD { out, src } => {
            let width = bits_of(out.ty)?;
            if !matches!(width, 32 | 64) {
                return Err(Fault::InvalidIr("MOVD/Q destination width".into()));
            }
            let value = u64::from_le_bytes(vatom(src, frame)?[..8].try_into().unwrap());
            frame.temps.insert(out.id, value & mask(width));
        }
        Effect::VLoadQ { out, addr } => {
            let data = state.memory.read(atom(addr, frame)?, 8, frame.key.pc)?;
            let mut arr = [0u8; 16];
            arr[..8].copy_from_slice(&data);
            frame.vtemps.insert(out.id, arr);
        }
        Effect::VStoreQ { addr, src } => {
            let value = vatom(src, frame)?;
            return state.memory.write(atom(addr, frame)?, &value[..8], frame.key.pc);
        }
        Effect::VStoreD { addr, src } => {
            let value = vatom(src, frame)?;
            return state.memory.write(atom(addr, frame)?, &value[..4], frame.key.pc);
        }
        Effect::VStore {
            addr,
            src,
            alignment,
        } => {
            let address = atom(addr, frame)?;
            if address % (*alignment as u64) != 0 {
                return Err(Fault::Memory {
                    pc,
                    message: format!("guest vector alignment fault at PC 0x{pc:x}"),
                });
            }
            let data = vatom(src, frame)?;
            state.memory.write(address, &data, pc)?;
        }
        // Fails closed until the pure-Rust 80-bit module is wired in; never a
        // silent placeholder result.
        Effect::F80 { op, .. } => {
            return Err(Fault::Unsupported(format!(
                "f80 effect {op:?} requires the 80-bit module"
            )))
        }
    }
    let _ = (program, out, err, options, stdin_buf, stdin_cursor);
    Ok(())
}
