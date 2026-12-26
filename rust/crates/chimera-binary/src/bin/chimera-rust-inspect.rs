//! `chimera-rust-inspect` — standalone CLI wrapper around the Rust inspector.
//!
//! Prints the same `TargetSpec` JSON as the Python `chimera inspect` command.
//! On failure it prints the structured error JSON to stderr and exits 1.
//! It never executes the inspected file.

use chimera_binary::{inspect_path, Limits, MAX_INPUT_BYTES};
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: chimera-rust-inspect [--max-input-bytes N] <path>\n\
         Prints bounded, offline binary metadata as JSON (never executes the file)."
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut limits = Limits::default();
    let mut path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy().into_owned();
        match text.as_str() {
            "-h" | "--help" => return usage(),
            "--version" => {
                println!("chimera-rust-inspect {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--max-input-bytes" => {
                let Some(value) = args.next() else {
                    return usage();
                };
                match value.to_string_lossy().parse::<usize>() {
                    Ok(value) if value > 0 && value <= MAX_INPUT_BYTES => {
                        limits.max_input_bytes = value;
                    }
                    _ => {
                        eprintln!("invalid --max-input-bytes value");
                        return ExitCode::from(2);
                    }
                }
            }
            _ if text.starts_with("--max-input-bytes=") => {
                let value = &text["--max-input-bytes=".len()..];
                match value.parse::<usize>() {
                    Ok(value) if value > 0 && value <= MAX_INPUT_BYTES => {
                        limits.max_input_bytes = value;
                    }
                    _ => {
                        eprintln!("invalid --max-input-bytes value");
                        return ExitCode::from(2);
                    }
                }
            }
            _ if path.is_none() => path = Some(PathBuf::from(arg)),
            _ => return usage(),
        }
    }
    let Some(path) = path else {
        return usage();
    };
    match inspect_path(&path, &limits) {
        Ok(spec) => match serde_json::to_string(&spec) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!(
                    "{{\"code\":\"internal\",\"message\":\"serialization failed: {}\"}}",
                    err
                );
                ExitCode::from(1)
            }
        },
        Err(err) => {
            eprintln!("{}", err.to_json());
            ExitCode::from(1)
        }
    }
}
