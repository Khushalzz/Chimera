//! Standalone native backend CLI. Input is shared IR JSON, not application source.
use chimera_codegen::emit_aarch64;
use chimera_ir::Program;
use std::{env, fs, path::PathBuf, process::Command};

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let input = PathBuf::from(args.next().ok_or("usage: chimera-native INPUT.ir.json --output OUTPUT --target aarch64-linux-musl|aarch64-linux-android --cc COMPILER [--emit-asm]")?);
    let mut output = None;
    let mut target = "aarch64-linux-musl".to_string();
    let mut cc = None;
    let mut assembly_only = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--output" => output = Some(PathBuf::from(args.next().ok_or("missing output")?)),
            "--target" => target = args.next().ok_or("missing target")?,
            "--cc" => cc = Some(args.next().ok_or("missing compiler")?),
            "--emit-asm" => assembly_only = true,
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    let output = output.ok_or("--output required")?;
    if output.exists() {
        return Err("output exists; refusing overwrite".into());
    }
    let android = match target.as_str() {
        "aarch64-linux-musl" => false,
        "aarch64-linux-android" => true,
        _ => return Err(format!("unsupported native target {target}")),
    };
    let p = Program::from_json(&fs::read_to_string(&input).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let asm = emit_aarch64(&p, android)?;
    if assembly_only {
        fs::write(&output, asm).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let compiler = cc.ok_or(
        "--cc required (Zig/Clang for Linux; official Android NDK clang driver for Android)",
    )?;
    let driver = PathBuf::from(&compiler);
    let zig = driver.file_name().is_some_and(|n| n == "zig");
    if android && (zig || !compiler.contains("aarch64-linux-android")) {
        return Err("Android requires the official NDK aarch64-linux-android<API>-clang driver; Linux output is not an Android substitute".into());
    }
    let source = output.with_extension("chimera.S");
    if source.exists() {
        return Err("assembly output exists; refusing overwrite".into());
    }
    fs::write(&source, asm).map_err(|e| e.to_string())?;
    let object = output.with_extension("chimera.o");
    if object.exists() {
        return Err("object output exists; refusing overwrite".into());
    }
    let mut compile = Command::new(&compiler);
    if zig {
        compile.args(["cc", "-target", "aarch64-linux-musl"]);
    } else if !android {
        compile.arg("--target=aarch64-linux-gnu");
    }
    let result = compile
        .args(["-c", "-x", "assembler", "-o"])
        .arg(&object)
        .arg(&source)
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "ARM64 assembly failed: {}",
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    let mut link = Command::new(&compiler);
    if zig {
        link.args(["cc", "-target", "aarch64-linux-musl"]);
    } else if !android {
        link.args(["--target=aarch64-linux-gnu", "-fuse-ld=lld"]);
    }
    if android {
        link.args(["-pie", "-Wl,-z,noexecstack"]);
    } else {
        link.args(["-nostdlib", "-static", "-Wl,-e,_start"]);
    }
    let result = link
        .args(["-Wl,--build-id=none", "-o"])
        .arg(&output)
        .arg(&object)
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "native link failed: {}",
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    let data = fs::read(&output).map_err(|e| e.to_string())?;
    if data.len() < 64
        || &data[..7] != b"\x7fELF\x02\x01\x01"
        || u16::from_le_bytes([data[18], data[19]]) != 183
    {
        return Err("linker did not emit little-endian ELF64 AArch64".into());
    }
    if android {
        let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
        let size = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
        let mut interpreter = false;
        for i in 0..count {
            let off = phoff
                .checked_add(i.checked_mul(size).ok_or("ELF overflow")?)
                .ok_or("ELF overflow")?;
            let ph = data
                .get(off..off + size)
                .ok_or("invalid ELF program headers")?;
            if ph.len() < 56 {
                return Err("invalid ELF64 program header".into());
            }
            if u32::from_le_bytes(ph[..4].try_into().unwrap()) == 3 {
                let start = u64::from_le_bytes(ph[8..16].try_into().unwrap()) as usize;
                let len = u64::from_le_bytes(ph[32..40].try_into().unwrap()) as usize;
                interpreter = data.get(start..start.checked_add(len).ok_or("ELF overflow")?)
                    == Some(b"/system/bin/linker64\0".as_slice());
            }
        }
        if !interpreter || u16::from_le_bytes([data[16], data[17]]) != 3 {
            return Err("Android output must be PIE with /system/bin/linker64".into());
        }
    }
    println!(
        "compiled {} IR blocks to {} ({target}); Rust ARM64 backend, no generated C",
        p.blocks.len(),
        output.display()
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("chimera-native: {e}");
        std::process::exit(1);
    }
}
