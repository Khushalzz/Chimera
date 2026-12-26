//! Integration tests: IR JSON round-trip and deterministic reference evaluation.

use chimera_ir::ir::{
    Atom, Block, ConstValue, Effect, Key, Program, RegDecl, Segment, Terminator, Ty, Value,
};
use chimera_ir::{evaluate, EvalOptions};
use chimera_ir::state::{PF_R, PF_X};

fn key(pc: u64) -> Key {
    Key { pc, context: Vec::new() }
}

fn v(id: u16) -> Value {
    Value { id, ty: Ty::Bits(64) }
}

fn b(id: u16) -> Value {
    Value { id, ty: Ty::Bool }
}

fn val(id: u16) -> Atom {
    Atom::Value { id, ty: Ty::Bits(64) }
}

fn sample_program() -> Program {
    let regs = vec![
        RegDecl { name: "rax".into(), width: 64 },
        RegDecl { name: "rdi".into(), width: 64 },
    ];
    let block0 = Block {
        key: key(0x2000),
        effects: vec![
            Effect::ReadReg { out: v(0), reg: "rdi".into(), lsb: 0 },
            Effect::Alu {
                out: v(1),
                alu: "add".into(),
                lhs: val(0),
                rhs: Atom::int(2, 64),
                flags: vec![("zero".into(), b(2)), ("carry".into(), b(3))],
            },
            Effect::WriteReg {
                reg: "rdi".into(),
                src: val(1),
                policy: "replace".into(),
                lsb: 0,
            },
            Effect::WriteFlag { name: "ZF".into(), src: Some(Atom::Value { id: 2, ty: Ty::Bool }) },
        ],
        terminator: Terminator::Branch {
            cond: Atom::Value { id: 2, ty: Ty::Bool },
            yes: key(0x2000),
            no: key(0x2100),
        },
    };
    let block1 = Block {
        key: key(0x2100),
        effects: vec![],
        terminator: Terminator::Syscall {
            service: "write".into(),
            args: vec![Atom::int(1, 64), Atom::int(0x1000, 64), Atom::int(6, 64)],
            result_reg: "rax".into(),
            next: key(0x2200),
            set_regs: vec![],
            undef_regs: vec![],
            undef_flags: vec!["CF".into()],
        },
    };
    let block2 = Block {
        key: key(0x2200),
        effects: vec![],
        terminator: Terminator::Exit { status: Atom::int(3, 64) },
    };
    Program {
        registers: regs,
        initial_regs: vec![("rax".into(), 0, u64::MAX), ("rdi".into(), 0, u64::MAX)],
        initial_flags: vec![],
        segments: vec![Segment {
            vaddr: 0x1000,
            data: b"Hello\n".to_vec(),
            memsz: 0x1000,
            flags: PF_R | PF_X,
        }],
        stack: None,
        entry: key(0x2000),
        blocks: vec![block0, block1, block2],
        vector_registers: vec![],
        initial_vectors: vec![],
        linux_runtime: false,
        process_entry: None,
    }
}

#[test]
fn json_round_trip_preserves_program() {
    let program = sample_program();
    let json = program.to_json().expect("serialize");
    let back = Program::from_json(&json).expect("deserialize");
    assert_eq!(program, back);
}

#[test]
fn interpreter_runs_alu_branch_syscall_exit() {
    let program = sample_program();
    let result = evaluate(&program, &EvalOptions::default()).expect("evaluate");
    assert_eq!(result.fault, None);
    assert_eq!(result.status, 3);
    assert_eq!(result.stdout, b"Hello\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn interpreter_reports_output_budget_fault() {
    let program = sample_program();
    let options = EvalOptions { output_limit: 2, ..EvalOptions::default() };
    let result = evaluate(&program, &options).expect("evaluate");
    assert_eq!(result.status, 125);
    assert!(result.fault.unwrap().contains("output budget"));
}

#[test]
fn undefined_flag_read_faults() {
    let mut program = sample_program();
    program.blocks[2].effects.push(Effect::ReadFlag {
        out: Value { id: 0, ty: Ty::Bool },
        name: "CF".into(),
    });
    program.blocks[1].terminator = Terminator::Goto { target: key(0x2200) };
    // Remove the undef_flags entry so CF stays undefined.
    program.blocks[0].effects.pop(); // drop explicit ZF write; branch uses SSA bool, not flag
    if let Terminator::Syscall { undef_flags, .. } = &mut program.blocks[1].terminator {
        undef_flags.clear();
    }
    // Force fall-through path by making block 0 branch on a false constant.
    program.blocks[0].terminator = Terminator::Branch {
        cond: Atom::bool(false),
        yes: key(0x2000),
        no: key(0x2100),
    };
    let result = evaluate(&program, &EvalOptions::default()).expect("evaluate");
    assert_eq!(result.status, 125);
    assert!(result.fault.unwrap().contains("undefined architecture flag CF"));
}

#[test]
fn alu_flags_match_x86_semantics() {
    use chimera_ir::interp::alu_flags;
    // 0x7f + 1 in 8-bit: result 0x80, signed overflow, sign set, zero clear
    let (r, f) = alu_flags("add", 8, 0x7f, 1).unwrap();
    assert_eq!(r, 0x80);
    assert_eq!(f["overflow"], true);
    assert_eq!(f["sign"], true);
    assert_eq!(f["zero"], false);
    assert_eq!(f["carry"], false);
    assert_eq!(f["aux"], true);
    // 0xff + 1: wraps to 0, carry set, zero set
    let (r, f) = alu_flags("add", 8, 0xff, 1).unwrap();
    assert_eq!(r, 0);
    assert_eq!(f["carry"], true);
    assert_eq!(f["zero"], true);
    // 0 - 1 in 8-bit: 0xff, borrow set, sign set
    let (r, f) = alu_flags("sub", 8, 0, 1).unwrap();
    assert_eq!(r, 0xff);
    assert_eq!(f["borrow"], true);
    assert_eq!(f["sign"], true);
    // arithmetic shift right keeps sign
    let (r, _) = alu_flags("ashr", 64, (-8i64) as u64, 1).unwrap();
    assert_eq!(r, (-4i64) as u64);
    let (r, _) = alu_flags("lshr", 64, (-8i64) as u64, 1).unwrap();
    assert_eq!(r, (-8i64 as u64) >> 1);
    // constant typing sanity
    assert_eq!(Atom::bool(true).ty(), Ty::Bool);
    assert_eq!(ConstValue::Int(5), ConstValue::Int(5));
}
