//! Format detection. Order and magic checks mirror
//! `chimera.metadata.classify_binary`, extended with WebAssembly and DOS.

use crate::limits::{Bytes, Limits};
use crate::{apk, dos, elf, macho, pe, wasm};
use chimera_core::{ChimeraError, Result, TargetSpec};

/// Detect the container format and dispatch to the bounded inspector.
///
/// An input that merely starts with `MZ` is routed to the PE inspector only
/// when `e_lfanew` points at a `PE\0\0` signature within the file; otherwise
/// it is treated as a DOS MZ executable.
pub fn inspect_bytes(bytes: &[u8], limits: &Limits) -> Result<TargetSpec> {
    limits.check_len(bytes.len())?;
    if bytes.starts_with(b"\x7fELF") {
        return elf::inspect(bytes);
    }
    if bytes.starts_with(b"MZ") {
        if bytes.len() >= 64 {
            let pe_offset = Bytes::new(bytes).u32(0x3c, true)? as usize;
            if pe_offset < bytes.len() && dos::has_pe_signature(bytes, pe_offset) {
                return pe::inspect(bytes, limits);
            }
        }
        return dos::inspect(bytes);
    }
    let Some(magic) = bytes.get(0..4) else {
        return Err(ChimeraError::malformed("metadata range outside file"));
    };
    if macho::thin_magic(magic).is_some() || macho::fat_magic(magic).is_some() {
        return macho::inspect(bytes);
    }
    if magic == b"\x00asm" {
        return wasm::inspect(bytes, limits);
    }
    if magic == b"PK\x03\x04" {
        return apk::inspect(bytes);
    }
    Err(ChimeraError::unrecognized("unrecognized binary format"))
}
