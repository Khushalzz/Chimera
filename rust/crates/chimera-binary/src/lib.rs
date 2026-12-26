//! `chimera-binary` — bounded, read-only binary format inspection for Chimera.
//!
//! Supported containers: ELF32/ELF64 (both byte orders), PE32/PE32+, Mach-O
//! (thin and universal), WebAssembly core modules and components, DOS MZ
//! executables and Android APK package metadata.
//!
//! This crate contains no `unsafe` code, never executes or maps the inspected
//! file, and never claims OS compatibility from a container format alone.
//!
//! Scope note: this is an *inspector*. No instruction decoder, IR, JIT or
//! native translator exists in Phase 3.

#![forbid(unsafe_code)]

mod apk;
mod detect;
mod dos;
mod elf;
mod gfx;
mod limits;
mod macho;
mod pe;
mod wasm;

use chimera_core::{ChimeraError, ErrorCode, Result, TargetSpec};
use std::io::Read;
use std::path::Path;

pub use limits::{Limits, MAX_INPUT_BYTES};
pub use wasm::inspect as inspect_wasm_bytes;

/// Inspect an in-memory image. The input size is checked before parsing.
pub fn inspect_bytes(bytes: &[u8], limits: &Limits) -> Result<TargetSpec> {
    detect::inspect_bytes(bytes, limits)
}

/// Read and inspect a regular file.
///
/// Symlinks are followed (matching Python's `open(..., O_RDONLY)`), but only
/// regular files are accepted. The size bound is checked twice: against the
/// directory metadata before reading, and against the actual bytes read, so a
/// file that grows between `stat` and `read` is still rejected.
pub fn inspect_path(path: &Path, limits: &Limits) -> Result<TargetSpec> {
    let metadata =
        std::fs::metadata(path).map_err(|err| ChimeraError::from_io("stat failed", &err))?;
    if !metadata.is_file() {
        return Err(ChimeraError::new(
            ErrorCode::NotRegularFile,
            "input not a regular file",
        ));
    }
    let declared = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    limits.check_len(declared)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|err| ChimeraError::from_io("open failed", &err))?;
    let opened = file
        .metadata()
        .map_err(|err| ChimeraError::from_io("stat failed", &err))?;
    if !opened.is_file() {
        return Err(ChimeraError::new(
            ErrorCode::NotRegularFile,
            "input not a regular file",
        ));
    }
    let declared = usize::try_from(opened.len()).unwrap_or(usize::MAX);
    limits.check_len(declared)?;
    let mut bytes = Vec::new();
    file.take((limits.max_input_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| ChimeraError::from_io("read failed", &err))?;
    inspect_bytes(&bytes, limits)
}
