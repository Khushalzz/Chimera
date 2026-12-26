//! `ir-eval` — evaluate a JSON-exported CHIMERA IR program with the Rust reference interpreter.
//!
//! Usage: ir-eval <program.ir.json> [--max-steps N] [--output-limit N]
//! Prints a one-line JSON summary (stdout/stderr as base64).

use chimera_ir::{evaluate, EvalOptions, Program};
use std::process::ExitCode;

fn b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: ir-eval <program.ir.json> [--max-steps N] [--output-limit N]");
        return ExitCode::from(2);
    }
    let mut options = EvalOptions::default();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--max-steps" if i + 1 < args.len() => {
                options.max_steps = args[i + 1].parse().unwrap_or(options.max_steps);
                i += 2;
            }
            "--output-limit" if i + 1 < args.len() => {
                options.output_limit = args[i + 1].parse().unwrap_or(options.output_limit);
                i += 2;
            }
            _ => i += 1,
        }
    }
    let text = match std::fs::read_to_string(&args[1]) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("cannot read {}: {err}", args[1]);
            return ExitCode::from(2);
        }
    };
    let program = match Program::from_json(&text) {
        Ok(program) => program,
        Err(err) => {
            eprintln!("invalid IR JSON: {err}");
            return ExitCode::from(2);
        }
    };
    match evaluate(&program, &options) {
        Ok(result) => {
            let fault = result
                .fault
                .map(|f| serde_json::to_string(&f).unwrap_or_else(|_| "null".into()))
                .unwrap_or_else(|| "null".into());
            println!(
                "{{\"status\":{},\"stdout_b64\":\"{}\",\"stderr_b64\":\"{}\",\"steps\":{},\"fault\":{}}}",
                result.status,
                b64(&result.stdout),
                b64(&result.stderr),
                result.steps,
                fault
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("invalid program: {err}");
            ExitCode::from(3)
        }
    }
}
