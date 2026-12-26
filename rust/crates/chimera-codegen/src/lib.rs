//! Rust-owned ARM64 instruction selection from binary-derived shared IR.
//! Emits relocatable AArch64 assembly; an established assembler/linker produces
//! machine code. No generated C, Python runtime or guest CPU emulator is used.
#![forbid(unsafe_code)]
use chimera_ir::ir::VValue;
use chimera_ir::{Atom, ConstValue, Effect, Key, Program, Terminator, Ty, Value};
mod runtime;
mod startup;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

const LIMIT: u64 = 4 * 1024 * 1024;
const FLAGS: [&str; 6] = ["CF", "ZF", "SF", "OF", "PF", "AF"];

#[derive(Default)]
struct Emitter {
    text: String,
    regs: HashMap<String, usize>,
    blocks: BTreeMap<Key, usize>,
    temps: HashMap<u16, (Ty, usize)>,
    vregs: HashMap<String, usize>,
    vtemps: HashMap<u16, usize>,
    serial: usize,
    // One message per UnimplementedTrap site, emitted into .rodata in order.
    unimplemented: Vec<Vec<u8>>,
}
impl Emitter {
    fn line(&mut self, s: impl AsRef<str>) {
        writeln!(self.text, "{}", s.as_ref()).unwrap();
    }
    // Conditional branches have a +/-1 MiB reach. Redirect fault edges
    // to a nearby unconditional branch at a non-fallthrough boundary.
    // Local numeric label 9 is reserved for this purpose.
    fn seal_fault_group(&mut self, start: usize) -> Result<usize, String> {
        // Generated text here contains only instructions, labels and comments.
        // One four-byte instruction uses at least four bytes of source.
        if self.text.len() - start >= 1024 * 1024 {
            return Err("native branch group too large".into());
        }
        let group = self.text[start..].replace(" .fault\n", " 9f\n");
        self.text.truncate(start);
        self.text.push_str(&group);
        self.line("9: b .fault");
        Ok(self.text.len())
    }

    fn imm(&mut self, reg: u8, n: u64) {
        self.line(format!("movz x{reg}, #{}", n & 65535));
        for shift in [16, 32, 48] {
            if (n >> shift) & 65535 != 0 {
                self.line(format!(
                    "movk x{reg}, #{}, lsl #{shift}",
                    (n >> shift) & 65535
                ));
            }
        }
    }
    fn label(&mut self) -> String {
        self.serial += 1;
        format!(".local_{}", self.serial)
    }
    fn reg(&self, name: &str) -> Result<usize, String> {
        self.regs
            .get(name)
            .copied()
            .ok_or_else(|| format!("undeclared register {name}"))
    }
    fn flag(&self, name: &str) -> Result<usize, String> {
        FLAGS
            .iter()
            .position(|f| *f == name)
            .map(|i| self.regs.len() * 16 + i * 16)
            .ok_or_else(|| format!("unknown flag {name}"))
    }
    fn width(ty: Ty) -> Result<u8, String> {
        match ty {
            Ty::Bits(w @ (8 | 16 | 32 | 64)) => Ok(w),
            Ty::Bool => Ok(1),
            _ => Err("invalid scalar width".into()),
        }
    }
    fn mask(&mut self, reg: u8, ty: Ty) -> Result<(), String> {
        let w = Self::width(ty)?;
        if w != 64 {
            self.line(format!("ubfx x{reg}, x{reg}, #0, #{w}"));
        }
        Ok(())
    }
    fn atom(&mut self, a: &Atom, reg: u8) -> Result<(), String> {
        match a {
            Atom::Const {
                value: ConstValue::Int(n),
                ty: Ty::Bits(_),
            } => {
                self.imm(reg, *n);
                self.mask(reg, a.ty())?;
            }
            Atom::Const {
                value: ConstValue::Bool(v),
                ty: Ty::Bool,
            } => self.imm(reg, u64::from(*v)),
            Atom::Value { id, ty } => {
                let (actual, slot) = self
                    .temps
                    .get(id)
                    .ok_or_else(|| format!("undefined SSA value {id}"))?;
                if actual != ty {
                    return Err(format!("SSA type mismatch {id}"));
                }
                self.line(format!("ldr x{reg}, [x21, #{}]", slot * 8));
            }
            _ => return Err("constant/type mismatch".into()),
        }
        Ok(())
    }
    fn save(&mut self, v: Value, reg: u8) -> Result<(), String> {
        Self::width(v.ty)?;
        if self.temps.contains_key(&v.id) {
            return Err(format!("duplicate SSA value {}", v.id));
        }
        let slot = self.temps.len();
        if slot >= 4096 {
            return Err("block SSA scratch limit exceeded".into());
        }
        self.line(format!("str x{reg}, [x21, #{}]", slot * 8));
        self.temps.insert(v.id, (v.ty, slot));
        Ok(())
    }
    fn read_reg(&mut self, name: &str, reg: u8, w: u8, lsb: u8) -> Result<(), String> {
        if w == 0 || w > 64 || u16::from(w) + u16::from(lsb) > 64 {
            return Err("invalid register slice".into());
        }
        let offset = self.reg(name)?;
        let mask = if w == 64 {
            u64::MAX
        } else {
            ((1u64 << w) - 1) << lsb
        };
        self.line(format!("ldr x10, [x20, #{}]", offset + 8));
        self.imm(11, mask);
        self.line("and x10, x10, x11\ncmp x10, x11\nb.ne .fault");
        self.line(format!("ldr x{reg}, [x20, #{offset}]"));
        if w != 64 {
            self.line(format!("ubfx x{reg}, x{reg}, #{lsb}, #{w}"));
        }
        Ok(())
    }
    fn write_reg(
        &mut self,
        name: &str,
        reg: u8,
        w: u8,
        lsb: u8,
        policy: &str,
    ) -> Result<(), String> {
        let offset = self.reg(name)?;
        match (policy, w, lsb) {
            ("replace", 64, 0) | ("zero_extend", 32, 0) => {
                self.line(format!("str x{reg}, [x20, #{offset}]"));
                self.imm(10, u64::MAX);
                self.line(format!("str x10, [x20, #{}]", offset + 8));
            }
            ("merge", 8 | 16, _) if u16::from(w) + u16::from(lsb) <= 64 => {
                self.line(format!("ldr x10, [x20, #{offset}]\nbfi x10, x{reg}, #{lsb}, #{w}\nstr x10, [x20, #{offset}]"));
                self.line(format!("ldr x10, [x20, #{}]", offset + 8));
                self.imm(11, ((1u64 << w) - 1) << lsb);
                self.line(format!(
                    "orr x10, x10, x11\nstr x10, [x20, #{}]",
                    offset + 8
                ));
            }
            _ => return Err("unsupported register write policy".into()),
        }
        Ok(())
    }
    fn jump(&mut self, key: &Key) -> Result<(), String> {
        let idx = self
            .blocks
            .get(key)
            .ok_or_else(|| format!("missing target {key:?}"))?;
        self.line(format!("b .block_{idx}"));
        Ok(())
    }
    fn stack_push(&mut self, stack: &str) -> Result<(), String> {
        self.line("mov x12, x0");
        self.read_reg(stack, 0, 64, 0)?;
        self.line("subs x13, x0, #8\nb.lo .fault\nmov x0, x13\nmov x1, #8\nbl .map_stack_write\nstr x12, [x0]\nmov x0, x13");
        self.write_reg(stack, 0, 64, 0, "replace")
    }
    fn stack_pop(&mut self, stack: &str, expected: Option<u64>) -> Result<(), String> {
        self.read_reg(stack, 0, 64, 0)?;
        self.line("mov x13, x0\nmov x1, #8\nbl .map_stack_read\nldr x12, [x0]");
        if let Some(pc) = expected {
            self.imm(10, pc);
            self.line("cmp x12, x10\nb.ne .fault");
        }
        self.line("add x0, x13, #8");
        self.write_reg(stack, 0, 64, 0, "replace")?;
        self.line("mov x0, x12");
        Ok(())
    }
    fn vread(&mut self, v: VValue, reg: u8) -> Result<(), String> {
        let slot = self.vtemps.get(&v.id).ok_or("undefined vector SSA value")?;
        self.line(format!("ldr q{reg}, [x25, #{}]", slot * 16));
        Ok(())
    }
    fn vsave(&mut self, v: VValue, reg: u8) -> Result<(), String> {
        let slot = self.vtemps.len();
        if slot >= 2048 || self.vtemps.insert(v.id, slot).is_some() {
            return Err("duplicate/oversized vector SSA".into());
        }
        self.line(format!("str q{reg}, [x25, #{}]", slot * 16));
        Ok(())
    }
    fn vconst(&mut self, data: &[u8], reg: u8) -> Result<(), String> {
        if data.len() != 16 {
            return Err("vector constant must be 16 bytes".into());
        }
        self.imm(0, u64::from_le_bytes(data[..8].try_into().unwrap()));
        self.imm(1, u64::from_le_bytes(data[8..].try_into().unwrap()));
        self.line(format!("fmov d{reg}, x0\nmov v{reg}.d[1], x1"));
        Ok(())
    }
    // Divide x1:x0 by x2. Work with unsigned magnitudes so both signed
    // minima have exact representations. x4/x5 preserve sign masks.
    fn divide_wide(&mut self, signed: bool, remainder: bool) {
        if signed {
            self.line(
                "asr x4, x1, #63
asr x5, x2, #63
eor x0, x0, x4
eor x1, x1, x4
subs x0, x0, x4
sbc x1, x1, x4
eor x2, x2, x5
sub x2, x2, x5
eor x5, x5, x4",
            );
        }
        // high >= divisor iff the unsigned quotient needs >64 bits.
        // Fast path uses hardware division. Otherwise shift one dividend
        // bit at a time into the remainder. Carry is its 65th bit.
        self.line(
            "cmp x1, x2
b.hs .fault
cbnz x1, 1f
udiv x3, x0, x2
msub x1, x3, x2, x0
mov x0, x3
b 4f
1:
mov x3, #64
2:
adds x0, x0, x0
adcs x1, x1, x1
b.cs 3f
cmp x1, x2
b.lo 5f
3:
sub x1, x1, x2
orr x0, x0, #1
5:
subs x3, x3, #1
b.ne 2b
4:",
        );
        if signed {
            // Maximum magnitude is INT64_MAX plus the quotient sign bit.
            self.line(
                "mov x3, #0x7fffffffffffffff
sub x3, x3, x5
cmp x0, x3
b.hi .fault
eor x0, x0, x5
sub x0, x0, x5
eor x1, x1, x4
sub x1, x1, x4",
            );
        }
        if remainder {
            self.line("mov x0, x1");
        }
    }
    fn fs_address(&mut self, disp: i64, width: u8) {
        self.line("cbz x26, .fault");
        self.imm(0, disp.unsigned_abs());
        self.line(if disp < 0 {
            "subs x0, x26, x0\nb.lo .fault"
        } else {
            "adds x0, x26, x0\nb.cs .fault"
        });
        self.imm(1, u64::from(width / 8));
        self.imm(2, (1u64 << 47) - u64::from(width / 8));
        self.line("cmp x0, x2\nb.hi .fault");
    }

    // Mapping helpers return a host address in x0 and clobber x2..x7.
    // Keep the write payload in x12 throughout translation and validation.
    fn mapped_store(&mut self, w: u8) {
        self.line("bl .map_write");
        self.line(match w {
            8 => "strb w12, [x0]",
            16 => "strh w12, [x0]",
            32 => "str w12, [x0]",
            _ => "str x12, [x0]",
        });
    }

    fn effect(&mut self, e: &Effect) -> Result<(), String> {
        match e {
            Effect::ReadReg { out, reg, lsb } => {
                self.read_reg(reg, 0, Self::width(out.ty)?, *lsb)?;
                self.save(*out, 0)?;
            }
            Effect::WriteReg {
                reg,
                src,
                policy,
                lsb,
            } => {
                self.atom(src, 0)?;
                self.write_reg(reg, 0, Self::width(src.ty())?, *lsb, policy)?;
            }
            Effect::ReadFlag { out, name } => {
                if out.ty != Ty::Bool {
                    return Err("flag result must be bool".into());
                }
                let off = self.flag(name)?;
                self.line(format!(
                    "ldr x10, [x20, #{}]\ncbz x10, .fault\nldr x0, [x20, #{off}]",
                    off + 8
                ));
                self.save(*out, 0)?;
            }
            Effect::WriteFlag { name, src } => {
                let off = self.flag(name)?;
                if let Some(a) = src {
                    if a.ty() != Ty::Bool {
                        return Err("flag source must be bool".into());
                    }
                    self.atom(a, 0)?;
                    self.line(format!(
                        "str x0, [x20, #{off}]\nmov x10, #1\nstr x10, [x20, #{}]",
                        off + 8
                    ));
                } else {
                    self.line(format!("str xzr, [x20, #{}]", off + 8));
                }
            }
            Effect::WriteFlagSelect {
                name,
                cond,
                yes,
                no,
            } => {
                let off = self.flag(name)?;
                if cond.ty() != Ty::Bool || yes.iter().chain(no.iter()).any(|a| a.ty() != Ty::Bool)
                {
                    return Err("invalid flag selection".into());
                }
                self.atom(cond, 10)?;
                // Evaluate both possible atoms so either runtime branch is
                // valid, then select value and definedness with the same cond.
                self.atom(yes.as_ref().unwrap_or(&Atom::bool(false)), 0)?;
                self.atom(no.as_ref().unwrap_or(&Atom::bool(false)), 1)?;
                let yes_defined = u64::from(yes.is_some());
                let no_defined = u64::from(no.is_some());
                self.imm(2, yes_defined);
                self.imm(3, no_defined);
                self.line("cmp x10, #0\ncsel x0, x0, x1, ne\ncsel x2, x2, x3, ne");
                self.line(format!(
                    "str x0, [x20, #{off}]\nstr x2, [x20, #{}]",
                    off + 8
                ));
            }
            Effect::MulHigh { out, lhs, rhs } => {
                if lhs.ty() != out.ty || rhs.ty() != out.ty {
                    return Err("MUL high operand type mismatch".into());
                }
                self.atom(lhs, 0)?;
                self.atom(rhs, 1)?;
                self.line(match out.ty {
                    Ty::Bits(32) => "umull x0, w0, w1\nlsr x0, x0, #32",
                    Ty::Bits(64) => "umulh x0, x0, x1",
                    _ => return Err("unsupported MUL high width".into()),
                });
                self.save(*out, 0)?;
            }
            Effect::Div {
                out,
                lhs,
                high,
                rhs,
                signed,
                remainder,
            } => {
                let w = Self::width(out.ty)?;
                if !matches!(w, 16 | 32 | 64) || [lhs, high, rhs].iter().any(|a| a.ty() != out.ty) {
                    return Err("invalid native DIV width".into());
                }
                self.atom(lhs, 0)?;
                self.atom(high, 1)?;
                self.atom(rhs, 2)?;
                self.line("cbz x2, .fault");
                if w < 64 {
                    // The concatenation is signed as a whole. Even INT64_MIN/-1
                    // wraps out of i32 range and is caught by the round trip.
                    self.line(format!("orr x0, x0, x1, lsl #{w}"));
                    if *signed {
                        if w == 16 {
                            self.line("sxtw x0, w0");
                        }
                        self.line(format!(
                            "sbfx x2, x2, #0, #{w}\nsdiv x3, x0, x2\nsbfx x4, x3, #0, #{w}"
                        ));
                    } else {
                        self.line(format!("udiv x3, x0, x2\nubfx x4, x3, #0, #{w}"));
                    }
                    self.line("cmp x4, x3\nb.ne .fault");
                    if *remainder {
                        self.line("msub x0, x3, x2, x0");
                    } else {
                        self.line("mov x0, x3");
                    }
                    self.mask(0, out.ty)?;
                } else {
                    self.divide_wide(*signed, *remainder);
                }
                self.save(*out, 0)?;
            }
            Effect::Alu {
                out,
                alu,
                lhs,
                rhs,
                flags,
            } => {
                if lhs.ty() != out.ty || rhs.ty() != out.ty || !out.ty.is_bits() {
                    return Err("ALU type mismatch".into());
                }
                self.atom(lhs, 0)?;
                self.atom(rhs, 1)?;
                let w = Self::width(out.ty)?;
                let op = match alu.as_str() {
                    "add" => "add",
                    "sub" => "sub",
                    "and" => "and",
                    "or" => "orr",
                    "xor" => "eor",
                    "mul" => "mul",
                    "shl" => "lslv",
                    "lshr" => "lsrv",
                    "ashr" => "asrv",
                    _ => return Err(format!("unsupported ALU {alu}")),
                };
                if matches!(alu.as_str(), "shl" | "lshr" | "ashr") && !matches!(w, 32 | 64) {
                    return Err("unsupported shift width".into());
                }
                // The IR masks shift counts modulo operand width. W-form
                // variable shifts also sign-fill ASR from bit 31.
                if w == 32 {
                    self.line(format!("{op} w2, w0, w1"));
                } else {
                    self.line(format!("{op} x2, x0, x1"));
                }
                self.mask(2, out.ty)?;
                self.save(*out, 2)?;
                for (name, v) in flags {
                    if v.ty != Ty::Bool || !chimera_ir::ir::alu_flag_allowed(alu, name) {
                        return Err(format!("invalid ALU flag {name}"));
                    }
                    match name.as_str() {
                        "zero" => self.line("cmp x2, #0\ncset x3, eq"),
                        "sign" => self.line(format!("ubfx x3, x2, #{}, #1", w - 1)),
                        "parity" => {
                            self.line("eor x3, x2, x2, lsr #4\neor x3, x3, x3, lsr #2\neor x3, x3, x3, lsr #1\neor x3, x3, #1\nand x3, x3, #1");
                        }
                        "borrow" => self.line("cmp x0, x1\ncset x3, lo"),
                        "carry" => self.line("cmp x2, x0\ncset x3, lo"),
                        "overflow" => {
                            self.line("eor x3, x0, x1\neor x4, x0, x2");
                            if alu == "add" {
                                self.line("bic x3, x4, x3");
                            } else {
                                self.line("and x3, x3, x4");
                            }
                            self.line(format!("ubfx x3, x3, #{}, #1", w - 1));
                        }
                        "aux" => self.line("eor x3, x0, x1\neor x3, x3, x2\nubfx x3, x3, #4, #1"),
                        _ => return Err(format!("unsupported ALU flag {name}")),
                    }
                    self.save(*v, 3)?;
                }
            }
            Effect::Cast { out, src, kind } => {
                let from = Self::width(src.ty())?;
                let to = Self::width(out.ty)?;
                if !src.ty().is_bits()
                    || !out.ty.is_bits()
                    || !matches!(
                        (kind.as_str(), from.cmp(&to)),
                        ("trunc", std::cmp::Ordering::Greater)
                            | ("zext" | "sext", std::cmp::Ordering::Less)
                    )
                {
                    return Err("invalid cast".into());
                }
                self.atom(src, 0)?;
                if kind == "sext" {
                    self.line(format!("sbfx x0, x0, #0, #{from}"));
                }
                self.mask(0, out.ty)?;
                self.save(*out, 0)?;
            }
            Effect::BoolNot { out, src } => {
                if src.ty() != Ty::Bool || out.ty != Ty::Bool {
                    return Err("bool_not type mismatch".into());
                }
                self.atom(src, 0)?;
                self.line("eor x0, x0, #1");
                self.save(*out, 0)?;
            }
            Effect::Select { out, cond, yes, no } => {
                if cond.ty() != Ty::Bool || yes.ty() != out.ty || no.ty() != out.ty {
                    return Err("select type mismatch".into());
                }
                self.atom(cond, 0)?;
                self.atom(yes, 1)?;
                self.atom(no, 2)?;
                self.line("cmp x0, #0\ncsel x0, x1, x2, ne");
                self.save(*out, 0)?;
            }
            Effect::Load { out, addr } => {
                if addr.ty() != Ty::Bits(64) || !out.ty.is_bits() {
                    return Err("invalid memory load types".into());
                }
                self.atom(addr, 0)?;
                let w = Self::width(out.ty)?;
                self.imm(1, u64::from(w / 8));
                self.line("bl .map_read");
                self.line(match w {
                    8 => "ldrb w0, [x0]",
                    16 => "ldrh w0, [x0]",
                    32 => "ldr w0, [x0]",
                    _ => "ldr x0, [x0]",
                });
                self.save(*out, 0)?;
            }
            Effect::FsStore { disp, src } => {
                if !src.ty().is_bits() {
                    return Err("FS store requires integer type".into());
                }
                let w = Self::width(src.ty())?;
                self.atom(src, 12)?;
                self.fs_address(*disp, w);
                self.mapped_store(w);
            }
            Effect::Store { addr, src } => {
                if addr.ty() != Ty::Bits(64) || !src.ty().is_bits() {
                    return Err("invalid memory store types".into());
                }
                self.atom(src, 12)?;
                self.atom(addr, 0)?;
                let w = Self::width(src.ty())?;
                self.imm(1, u64::from(w / 8));
                self.mapped_store(w);
            }
            Effect::Push64 { stack_reg, src } => {
                if src.ty() != Ty::Bits(64) {
                    return Err("push requires i64".into());
                }
                self.atom(src, 0)?;
                self.stack_push(stack_reg)?;
            }
            Effect::Pop64 { out, stack_reg } => {
                if out.ty != Ty::Bits(64) {
                    return Err("pop requires i64".into());
                }
                self.stack_pop(stack_reg, None)?;
                self.save(*out, 0)?;
            }
            Effect::CheckTarget { src, expected } => {
                if src.ty() != Ty::Bits(64) {
                    return Err("target check requires i64".into());
                }
                self.atom(src, 0)?;
                self.imm(10, *expected);
                self.line("cmp x0, x10\nb.ne .fault");
            }
            Effect::FsLoad { out, disp } => {
                let w = Self::width(out.ty)?;
                if !out.ty.is_bits() {
                    return Err("FS load requires integer type".into());
                }
                self.fs_address(*disp, w);
                self.line("bl .map_read");
                self.line(match w {
                    8 => "ldrb w0, [x0]",
                    16 => "ldrh w0, [x0]",
                    32 => "ldr w0, [x0]",
                    _ => "ldr x0, [x0]",
                });
                self.save(*out, 0)?;
            }
            Effect::VConst { out, data } => {
                self.vconst(data, 0)?;
                self.vsave(*out, 0)?;
            }
            Effect::VReadReg { out, reg } => {
                let off = *self.vregs.get(reg).ok_or("undeclared vector register")?;
                self.line(format!(
                    "ldr x10, [x24, #{}]\ncbz x10, .fault\nldr q0, [x24, #{off}]",
                    off + 16
                ));
                self.vsave(*out, 0)?;
            }
            Effect::VWriteReg { reg, src } => {
                let off = *self.vregs.get(reg).ok_or("undeclared vector register")?;
                if let Some(v) = src {
                    self.vread(*v, 0)?;
                    self.line(format!(
                        "str q0, [x24, #{off}]\nmov x10, #1\nstr x10, [x24, #{}]",
                        off + 16
                    ));
                } else {
                    self.line(format!("str xzr, [x24, #{}]", off + 16));
                }
            }
            Effect::VMovD { out, src } => {
                self.atom(src, 0)?;
                self.line(match src.ty() {
                    Ty::Bits(32) => "fmov s0, w0",
                    Ty::Bits(64) => "fmov d0, x0",
                    _ => return Err("MOVD/MOVQ requires i32 or i64".into()),
                });
                self.vsave(*out, 0)?;
            }
            Effect::VXor { out, lhs, rhs }
            | Effect::VAnd { out, lhs, rhs }
            | Effect::VOr { out, lhs, rhs }
            | Effect::VUnpackLo8 { out, lhs, rhs } => {
                self.vread(*lhs, 0)?;
                self.vread(*rhs, 1)?;
                let op = match e {
                    Effect::VXor { .. } => "eor",
                    Effect::VAnd { .. } => "and",
                    Effect::VOr { .. } => "orr",
                    _ => "zip1",
                };
                self.line(format!("{op} v2.16b, v0.16b, v1.16b"));
                self.vsave(*out, 2)?;
            }
            Effect::VShuffleLo16 { out, src, imm8 } | Effect::VShuffle32 { out, src, imm8 } => {
                self.vread(*src, 0)?;
                let width = if matches!(e, Effect::VShuffle32 { .. }) {
                    4
                } else {
                    2
                };
                let mut indices: Vec<u8> = (0..16).collect();
                for i in 0..4 {
                    for byte in 0..width {
                        indices[i * width + byte] =
                            (((usize::from(*imm8) >> (2 * i)) & 3) * width + byte) as u8;
                    }
                }
                self.vconst(&indices, 1)?;
                self.line("tbl v0.16b, {v0.16b}, v1.16b");
                self.vsave(*out, 0)?;
            }
            Effect::VLoad {
                out,
                addr,
                alignment,
            } => {
                if addr.ty() != Ty::Bits(64) || !matches!(alignment, 1 | 16) {
                    return Err("invalid vector load".into());
                }
                self.atom(addr, 0)?;
                if *alignment == 16 {
                    self.line("tst x0, #15\nb.ne .fault");
                }
                self.imm(1, 16);
                self.line("bl .map_read\nldr q0, [x0]");
                self.vsave(*out, 0)?;
            }
            Effect::VLoadQ { out, addr } => {
                if addr.ty() != Ty::Bits(64) {
                    return Err("invalid vector qword load".into());
                }
                self.atom(addr, 0)?;
                self.imm(1, 8);
                self.line("bl .map_read\nldr d0, [x0]");
                self.vsave(*out, 0)?;
            }
            Effect::VStoreQ { addr, src } => {
                if addr.ty() != Ty::Bits(64) {
                    return Err("invalid vector qword store".into());
                }
                self.vread(*src, 0)?;
                self.atom(addr, 0)?;
                self.imm(1, 8);
                self.line("bl .map_write\nstr d0, [x0]");
            }
            Effect::VMulUDQ { out, lhs, rhs } => {
                self.vread(*lhs, 0)?;
                self.vread(*rhs, 1)?;
                self.line(
                    "uzp1 v0.4s, v0.4s, v0.4s\nuzp1 v1.4s, v1.4s, v1.4s\numull v0.2d, v0.2s, v1.2s",
                );
                self.vsave(*out, 0)?;
            }
            Effect::VUnpackLo32 { out, lhs, rhs } => {
                self.vread(*lhs, 0)?;
                self.vread(*rhs, 1)?;
                self.line("zip1 v0.4s, v0.4s, v1.4s");
                self.vsave(*out, 0)?;
            }
            Effect::VCmpGt32 { out, lhs, rhs } => {
                self.vread(*lhs, 0)?;
                self.vread(*rhs, 1)?;
                self.line("cmgt v0.4s, v0.4s, v1.4s");
                self.vsave(*out, 0)?;
            }
            Effect::VPandN { out, lhs, rhs } => {
                self.vread(*lhs, 0)?;
                self.vread(*rhs, 1)?;
                self.line("bic v0.16b, v1.16b, v0.16b");
                self.vsave(*out, 0)?;
            }
            Effect::VExtractD { out, src } => {
                self.vread(*src, 0)?;
                self.line(match out.ty {
                    Ty::Bits(32) => "umov w0, v0.s[0]",
                    Ty::Bits(64) => "umov x0, v0.d[0]",
                    _ => return Err("MOVD/MOVQ requires i32 or i64".into()),
                });
                self.save(*out, 0)?;
            }
            Effect::VStoreD { addr, src } => {
                if addr.ty() != Ty::Bits(64) {
                    return Err("invalid vector dword store".into());
                }
                self.vread(*src, 0)?;
                self.atom(addr, 0)?;
                self.imm(1, 4);
                self.line("bl .map_write\nstr s0, [x0]");
            }
            Effect::VStore {
                addr,
                src,
                alignment,
            } => {
                if addr.ty() != Ty::Bits(64) || !matches!(alignment, 1 | 16) {
                    return Err("invalid vector store".into());
                }
                self.vread(*src, 0)?;
                self.atom(addr, 0)?;
                if *alignment == 16 {
                    self.line("tst x0, #15\nb.ne .fault");
                }
                self.imm(1, 16);
                self.line("bl .map_write\nstr q0, [x0]");
            }
            // Fails closed until x87 helper calls are lowered; never a silent stub.
            Effect::F80 { op, .. } => {
                return Err(format!("f80 effect {op:?} is not lowered yet"))
            }
        }
        Ok(())
    }
    fn term(&mut self, t: &Terminator) -> Result<(), String> {
        match t {
            Terminator::Goto { target } => self.jump(target)?,
            Terminator::Branch { cond, yes, no } => {
                if cond.ty() != Ty::Bool {
                    return Err("branch condition must be bool".into());
                }
                self.atom(cond, 0)?;
                let yes = self.blocks.get(yes).ok_or("missing branch target")?;
                self.line(format!("cbz x0, 6f\nb .block_{yes}\n6:"));
                self.jump(no)?;
            }
            Terminator::Call {
                target,
                return_pc,
                stack_reg,
            } => {
                self.imm(0, *return_pc);
                self.stack_push(stack_reg)?;
                self.jump(target)?;
            }
            Terminator::Ret {
                target,
                expected,
                stack_reg,
            } => {
                self.stack_pop(stack_reg, Some(*expected))?;
                self.jump(target)?;
            }
            Terminator::LinkCall {
                target,
                return_pc,
                link_reg,
            } => {
                self.imm(0, *return_pc);
                self.write_reg(link_reg, 0, 64, 0, "replace")?;
                self.jump(target)?;
            }
            Terminator::LinkRet {
                target,
                expected,
                link_reg,
            } => {
                self.read_reg(link_reg, 0, 64, 0)?;
                self.imm(10, *expected);
                self.line("cmp x0, x10\nb.ne .fault");
                self.jump(target)?;
            }
            Terminator::Exit { status } => {
                if status.ty() != Ty::Bits(64) {
                    return Err("exit status requires i64".into());
                }
                self.atom(status, 0)?;
                self.line("and x0, x0, #255\nmov x8, #93\nsvc #0\nbrk #0");
            }
            Terminator::GuestTrap => self.line("b .fault"),
            // Same message and status as the Python reference interpreter.
            Terminator::UnimplementedTrap { kind, pc, text } => {
                let message = format!("CHIMERA: unimplemented {kind} at guest 0x{pc:x}: {text}\n");
                let length = message.len();
                let index = self.unimplemented.len();
                self.unimplemented.push(message.into_bytes());
                self.line(format!(
                    "adrp x1, .unimplemented_{index}\nadd x1, x1, :lo12:.unimplemented_{index}\nmov x2, #{length}\nmov x0, #2\nmov x8, #64\nsvc #0\nmov x0, #124\nmov x8, #93\nsvc #0\nbrk #0"
                ));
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
                let stream = matches!(service.as_str(), "read" | "write");
                let arity = if stream {
                    Some(3)
                } else {
                    runtime::arity(service)
                };
                if arity != Some(args.len()) || args.iter().any(|a| a.ty() != Ty::Bits(64)) {
                    return Err(format!("native runtime service unsupported: {service}"));
                }
                if !stream {
                    for (i, a) in args.iter().enumerate() {
                        self.atom(a, i as u8)?;
                    }
                    self.line(format!("bl .service_{service}"));
                } else {
                    self.atom(&args[0], 14)?;
                    self.atom(&args[1], 0)?;
                    self.atom(&args[2], 1)?;
                    self.imm(10, LIMIT);
                    self.line("cmp x1, x10\nb.hi .fault\nmov x15, x1");
                    if service == "write" {
                        self.line("cmp x14, #1\nb.lo .fault\ncmp x14, #2\nb.hi .fault\nadds x10, x23, x15\nb.cs .fault");
                        self.imm(11, LIMIT);
                        self.line("cmp x10, x11\nb.hi .fault\nbl .map_read\nmov x1, x0\nmov x0, x14\nmov x2, x15\nmov x8, #64\nsvc #0\ncmp x0, #0\nb.lt .fault\nadd x23, x23, x0");
                    } else {
                        self.line("cbnz x14, .fault\nmov x16, x0\nbl .map_probe_write\ncbz x0, .fault\nmov x1, x0\nmov x0, #0\nmov x2, x15\nmov x8, #63\nsvc #0");
                        let done = self.label();
                        self.line(format!("cmp x0, #0\nb.le {done}\nmov x17, x0\nmov x1, x0\nmov x0, x16\nbl .map_write\nmov x0, x17\n{done}:"));
                    }
                }
                self.write_reg(result_reg, 0, 64, 0, "replace")?;
                for (reg, a) in set_regs {
                    self.atom(a, 0)?;
                    self.write_reg(reg, 0, Self::width(a.ty())?, 0, "replace")?;
                }
                for reg in undef_regs {
                    let off = self.reg(reg)?;
                    self.line(format!("str xzr, [x20, #{}]", off + 8));
                }
                for name in undef_flags {
                    let off = self.flag(name)?;
                    self.line(format!("str xzr, [x20, #{}]", off + 8));
                }
                self.jump(next)?;
            }
            _ => {
                return Err(
                    "dynamic shadow-stack terminators not yet supported by native backend".into(),
                )
            }
        }
        Ok(())
    }
}

/// Lower shared IR into AArch64 assembly. `android` selects a Bionic CRT `main`
/// entry; use the official NDK driver for linking, never relabel a Linux ELF.
pub fn emit_aarch64(p: &Program, android: bool) -> Result<String, String> {
    let mut e = Emitter::default();
    if p.registers.len() > 128 || p.blocks.len() > 100_000 {
        return Err("native program resource limit".into());
    }
    for (i, r) in p.registers.iter().enumerate() {
        if r.width != 64 || e.regs.insert(r.name.clone(), i * 16).is_some() {
            return Err("invalid register declarations".into());
        }
    }
    for (i, b) in p.blocks.iter().enumerate() {
        if e.blocks.insert(b.key.clone(), i).is_some() {
            return Err("duplicate block key".into());
        }
    }
    let entry = if android { "main" } else { "_start" };
    e.line(format!(".text\n.p2align 2\n.global {entry}\n.type {entry}, %function\n{entry}:\nadrp x20, .state\nadd x20, x20, :lo12:.state\nadrp x21, .scratch\nadd x21, x21, :lo12:.scratch"));
    if android && p.process_entry.is_some() {
        e.line("mov w19, w0\nmov x29, x1");
    }
    e.imm(22, 1_000_000);
    e.imm(23, 0);
    e.line("adrp x24, .vstate\nadd x24, x24, :lo12:.vstate\nadrp x25, .vscratch\nadd x25, x25, :lo12:.vscratch\nmov x26, #0\nmov x27, #0\nmov x28, #0");
    if p.vector_registers.len() > 128 {
        return Err("vector register resource limit".into());
    }
    for (i, r) in p.vector_registers.iter().enumerate() {
        if e.vregs.insert(r.name.clone(), i * 32).is_some() {
            return Err("duplicate vector register".into());
        }
    }
    for (name, data) in &p.initial_vectors {
        let off = *e.vregs.get(name).ok_or("undeclared initial vector")?;
        if let Some(data) = data {
            e.vconst(data, 0)?;
            e.line(format!(
                "str q0, [x24, #{off}]\nmov x0, #1\nstr x0, [x24, #{}]",
                off + 16
            ));
        }
    }
    for (name, n, defined) in &p.initial_regs {
        let off = e.reg(name)?;
        e.imm(0, *n);
        e.line(format!("str x0, [x20, #{off}]"));
        e.imm(0, *defined);
        e.line(format!("str x0, [x20, #{}]", off + 8));
    }
    for (name, v) in &p.initial_flags {
        if let Some(v) = v {
            let off = e.flag(name)?;
            e.imm(0, u64::from(*v));
            e.line(format!(
                "str x0, [x20, #{off}]\nmov x0, #1\nstr x0, [x20, #{}]",
                off + 8
            ));
        }
    }
    if let Some(entry) = &p.process_entry {
        startup::emit(&mut e, p, entry, android)?;
    }
    e.jump(&p.entry)?;
    let mut group = e.seal_fault_group(0)?;
    for (i, b) in p.blocks.iter().enumerate() {
        e.temps.clear();
        e.vtemps.clear();
        if !p.linux_runtime
            && (b
                .effects
                .iter()
                .any(|e| matches!(e, Effect::FsLoad { .. } | Effect::FsStore { .. }))
                || matches!(&b.terminator, Terminator::GuestTrap | Terminator::UnimplementedTrap { .. })
                || matches!(&b.terminator,Terminator::Syscall {service,..} if runtime::arity(service).is_some()))
        {
            return Err("virtual Linux runtime requires explicit opt-in".into());
        }
        e.line(format!(".block_{i}:"));
        e.imm(10, b.effects.len() as u64 + 1);
        e.line("subs x22, x22, x10\nb.lo .fault");
        for effect in &b.effects {
            e.effect(effect)?;
        }
        e.term(&b.terminator)?;
        if e.text.len() - group >= 512 * 1024 {
            group = e.seal_fault_group(group)?;
        }
    }
    e.seal_fault_group(group)?;
    let mut regions = Vec::new();
    let mut total = 0u64;
    for (i, s) in p.segments.iter().enumerate() {
        let end = s.vaddr.checked_add(s.memsz).ok_or("segment overflow")?;
        total = total.checked_add(s.memsz).ok_or("memory size overflow")?;
        if s.data.len() as u64 > s.memsz || s.memsz == 0 || s.flags & !7 != 0 || s.flags & 3 == 3 {
            return Err("invalid segment".into());
        }
        regions.push((s.vaddr, end, s.flags, format!(".segment_{i}")));
    }
    if let Some(s) = &p.stack {
        let end = s.base.checked_add(s.size).ok_or("stack overflow")?;
        total = total.checked_add(s.size).ok_or("memory size overflow")?;
        if s.initial.len() as u64 > s.size || s.size == 0 {
            return Err("invalid stack initialization".into());
        }
        regions.push((s.base, end, 6, ".stack".into()));
    }
    if total > LIMIT {
        return Err("native guest memory exceeds 4 MiB".into());
    }
    for (i, a) in regions.iter().enumerate() {
        if regions[i + 1..].iter().any(|b| a.0 < b.1 && b.0 < a.1) {
            return Err("overlapping guest memory regions".into());
        }
    }
    if p.linux_runtime
        && regions
            .iter()
            .any(|r| r.0 < runtime::ARENA_BASE + runtime::ARENA_SIZE && runtime::ARENA_BASE < r.1)
    {
        return Err("guest region overlaps virtual mmap arena".into());
    }
    for (helper, permission) in [
        ("read", 4),
        ("write", 2),
        ("stack_read", 6),
        ("stack_write", 6),
        ("probe_read", 4),
        ("probe_write", 2),
        ("poll_read", 4),
    ] {
        let probe = helper.starts_with("probe") || helper == "poll_read";
        let failure = if probe { e.label() } else { ".fault".into() };
        e.line(format!(".map_{helper}:\nadds x2, x0, x1\nb.cs {failure}"));
        for (base, end, flags, label) in &regions {
            if flags & permission != permission
                || (helper.starts_with("stack") && label != ".stack")
            {
                continue;
            }
            let next = e.label();
            e.imm(3, *base);
            e.line(format!("cmp x0, x3\nb.lo {next}"));
            e.imm(4, *end);
            e.line(format!("cmp x2, x4\nb.hi {next}\nsub x0, x0, x3"));
            if label == ".stack" && !helper.starts_with("probe") {
                let loop_label = e.label();
                let done = e.label();
                e.line(format!("adrp x5, .stack_defined\nadd x5, x5, :lo12:.stack_defined\nadd x5, x5, x0\nmov x6, x1\ncbz x6, {done}\n{loop_label}:"));
                if helper.ends_with("write") {
                    e.line("mov w7, #1\nstrb w7, [x5], #1");
                } else {
                    e.line(format!("ldrb w7, [x5], #1\ncbz w7, {failure}"));
                }
                e.line(format!("subs x6, x6, #1\nb.ne {loop_label}\n{done}:"));
            }
            e.line(format!(
                "adrp x3, {label}\nadd x3, x3, :lo12:{label}\nadd x0, x0, x3\nret\n{next}:"
            ));
        }
        if p.linux_runtime && !helper.starts_with("stack") {
            e.imm(3, runtime::ARENA_BASE);
            // Each page stores the exclusive arena offset of its own
            // allocation. Adjacent mmap results are distinct guest objects.
            e.line(format!(
                "cmp x0, x3
b.lo {failure}
sub x0, x0, x3
cmp x0, x28
b.hs {failure}
sub x2, x2, x3
lsr x4, x0, #12
adrp x3, .arena_ends
add x3, x3, :lo12:.arena_ends
ldr w4, [x3, x4, lsl #2]
cbz w4, {failure}
cmp x2, x4
b.hi {failure}
adrp x3, .arena
add x3, x3, :lo12:.arena
add x0, x0, x3
ret"
            ));
        }
        if probe {
            e.line(format!("{failure}:\nmov x0, #0\nret"));
        } else {
            e.line("b .fault");
        }
    }
    if p.linux_runtime {
        e.line(runtime::helpers());
    }
    e.line(".fault:\nmov x0, #2\nadrp x1, .fault_message\nadd x1, x1, :lo12:.fault_message\nmov x2, #30\nmov x8, #64\nsvc #0\nmov x0, #125\nmov x8, #93\nsvc #0\nbrk #0\n.section .rodata\n.fault_message:\n.ascii \"CHIMERA: native runtime fault\\n\"");
    // Still in .rodata: one NUL-free byte string per unimplemented trap site.
    for i in 0..e.unimplemented.len() {
        let message = e.unimplemented[i].clone();
        e.line(format!(".unimplemented_{i}:"));
        bytes(&mut e, &message);
    }
    e.line(format!(
        ".bss\n.p2align 4\n.state: .zero {}\n.scratch: .zero 32768",
        p.registers.len() * 16 + 96
    ));
    e.line(format!(
        ".vstate: .zero {}\n.vscratch: .zero 32768\n.arena: .zero {}",
        p.vector_registers.len() * 32,
        if p.linux_runtime {
            runtime::ARENA_SIZE
        } else {
            0
        }
    ));
    if p.linux_runtime {
        e.line(format!(
            ".arena_ends: .zero {}",
            (runtime::ARENA_SIZE >> 12) * 4
        ));
    }
    e.line(".data\n.p2align 4");
    for (i, s) in p.segments.iter().enumerate() {
        e.line(format!(".segment_{i}:"));
        bytes(&mut e, &s.data);
        e.line(format!(".zero {}", s.memsz - s.data.len() as u64));
    }
    if let Some(s) = &p.stack {
        e.line(format!(
            ".stack:\n.zero {}",
            s.size - s.initial.len() as u64
        ));
        bytes(&mut e, &s.initial);
        e.line(format!(
            ".stack_defined:\n.zero {}\n.fill {},1,1",
            s.size - s.initial.len() as u64,
            s.initial.len()
        ));
    }
    e.line(".section .note.GNU-stack,\"\",%progbits");
    Ok(e.text)
}
fn bytes(e: &mut Emitter, data: &[u8]) {
    for chunk in data.chunks(32) {
        e.line(format!(
            ".byte {}",
            chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn minimal() -> Program {
        Program::from_json(r#"{"registers":[],"entry":{"pc":1},"blocks":[{"key":{"pc":1},"effects":[],"terminator":{"op":"exit","status":{"k":"const","value":7,"ty":64}}}]}"#).unwrap()
    }
    #[test]
    fn emits_native_entry_and_android_crt_entry() {
        assert!(emit_aarch64(&minimal(), false).unwrap().contains("_start:"));
        assert!(emit_aarch64(&minimal(), true).unwrap().contains("main:"));
    }
    #[test]
    fn unimplemented_trap_prints_its_message_and_exits_124() {
        let p = Program::from_json(r#"{"registers":[],"linux_runtime":true,"entry":{"pc":1},"blocks":[{"key":{"pc":1},"effects":[],"terminator":{"op":"unimplemented_trap","kind":"instruction","pc":16865273,"text":"fld xword ptr [rbp - 0x90]"}}]}"#).unwrap();
        // The emitter embeds the same message the reference interpreter prints.
        let message = format!("CHIMERA: unimplemented {} at guest 0x{:x}: {}\n", "instruction", 16865273u64, "fld xword ptr [rbp - 0x90]");
        let asm = emit_aarch64(&p, false).unwrap();
        assert!(asm.contains(&format!("adrp x1, .unimplemented_0\nadd x1, x1, :lo12:.unimplemented_0\nmov x2, #{}\nmov x0, #2\nmov x8, #64\nsvc #0\nmov x0, #124\nmov x8, #93\nsvc #0\nbrk #0", message.len())));
        assert!(asm.contains(".unimplemented_0:\n.byte 67,72,73,77,69,82,65,58,32"));
        // The opt-in trap is a Linux-runtime feature; without the opt-in it is rejected.
        let mut q = p.clone();
        q.linux_runtime = false;
        assert!(emit_aarch64(&q, false).is_err());
    }
    #[test]
    fn f80_effect_is_rejected_until_helpers_are_lowered() {
        let mut p = minimal();
        p.blocks[0].effects = vec![Effect::F80 { op: "add".into(), outs: vec![], ins: vec![] }];
        assert_eq!(emit_aarch64(&p, false).unwrap_err(), "f80 effect \"add\" is not lowered yet");
    }
    #[test]
    fn reject_malformed_dividend_before_codegen() {
        let mut p = minimal();
        for (width, high) in [(8, 8), (16, 32), (32, 16), (64, 32)] {
            let operand = |w| Atom::Const {
                value: ConstValue::Int(1),
                ty: Ty::Bits(w),
            };
            p.blocks[0].effects = vec![Effect::Div {
                out: Value {
                    id: 1,
                    ty: Ty::Bits(width),
                },
                lhs: operand(width),
                high: operand(high),
                rhs: operand(width),
                signed: false,
                remainder: true,
            }];
            assert_eq!(
                emit_aarch64(&p, false).unwrap_err(),
                "invalid native DIV width"
            );
        }
    }

    #[test]
    fn vector_memory_width_matches_mapping() {
        let mut p = minimal();
        let src = VValue { id: 1 };
        let addr = Atom::Const {
            value: ConstValue::Int(0),
            ty: Ty::Bits(64),
        };
        p.blocks[0].effects = vec![
            Effect::VConst {
                out: src,
                data: vec![255; 16],
            },
            Effect::VStoreD {
                addr: addr.clone(),
                src,
            },
            Effect::VStoreQ { addr, src },
        ];
        let asm = emit_aarch64(&p, false).unwrap();
        assert!(asm.contains("movz x1, #4\nbl .map_write\nstr s0, [x0]"));
        assert!(asm.contains("movz x1, #8\nbl .map_write\nstr d0, [x0]"));
    }

    #[test]
    fn rejects_missing_targets_duplicate_blocks_and_overlap() {
        let mut p = minimal();
        p.entry.pc = 2;
        assert!(emit_aarch64(&p, false).is_err());
        p = minimal();
        p.blocks.push(p.blocks[0].clone());
        assert!(emit_aarch64(&p, false).is_err());
        p = minimal();
        p.segments = vec![
            chimera_ir::Segment {
                vaddr: 4,
                memsz: 8,
                data: vec![],
                flags: 6
            };
            2
        ];
        assert!(emit_aarch64(&p, false).is_err());
    }
}
