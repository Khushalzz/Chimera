//! DOS MZ executable headers (real mode). Plain `.COM` files have no magic
//! and are therefore not detectable without caller-supplied context; they are
//! out of scope for content-based inspection.

use crate::limits::Bytes;
use chimera_core::{
    Arch, BinaryKind, ChimeraError, DosDetails, Endianness, ExecutableFormat, InspectionDetails,
    OperatingSystem, Result, TargetSpec,
};

use crate::elf::DEPENDENCY_NOTE;

/// Classic DOS MZ header is 28 bytes; the `e_lfanew` field at 0x3c only
/// exists in the 64-byte "new executable" (NE/PE/LX/LE) layout.
const MZ_HEADER_MIN: usize = 28;

/// Whether the bytes at `offset` start a PE image.
pub(crate) fn has_pe_signature(bytes: &[u8], offset: usize) -> bool {
    bytes
        .get(offset..offset + 4)
        .is_some_and(|magic| magic == b"PE\0\0")
}

/// Inspect a DOS MZ executable (no PE header).
pub fn inspect(bytes: &[u8]) -> Result<TargetSpec> {
    if bytes.len() < MZ_HEADER_MIN {
        return Err(ChimeraError::malformed("truncated DOS MZ header"));
    }
    let data = Bytes::new(bytes);
    let pages = data.u16(2, true)?;
    let relocations = data.u16(6, true)?;
    let header_paragraphs = data.u16(8, true)?;
    let initial_ss = data.u16(14, true)?;
    let initial_sp = data.u16(16, true)?;
    let initial_cs = data.u16(22, true)?;
    let initial_ip = data.u16(24, true)?;
    let header_size = (header_paragraphs as usize)
        .checked_mul(16)
        .ok_or_else(|| ChimeraError::malformed("invalid DOS header size"))?;
    if header_paragraphs < 2 || header_size > bytes.len() {
        return Err(ChimeraError::malformed(
            "invalid DOS header size or oversized header",
        ));
    }
    let pe_header_offset = if bytes.len() >= 64 {
        Some(data.u32(0x3c, true)?)
    } else {
        None
    };
    let entry = (initial_cs as u64) * 16 + initial_ip as u64;
    Ok(TargetSpec {
        format: ExecutableFormat::Dos,
        architectures: vec![Arch::X86],
        abi: "DOS MZ executable header (real mode)".to_string(),
        kind: BinaryKind::DosMzExecutable,
        bits: Some(16),
        endian: Some(Endianness::Little),
        target_os: Some(OperatingSystem::Dos),
        interpreter: None,
        dependencies: None,
        graphics_apis: None,
        package_name: None,
        native_abis: None,
        platforms: Vec::new(),
        details: InspectionDetails {
            entry_point: Some(entry),
            dos: Some(DosDetails {
                header_paragraphs,
                pages,
                relocations,
                header_size: header_size as u16,
                initial_cs,
                initial_ip,
                initial_ss,
                initial_sp,
                pe_header_offset,
            }),
            ..InspectionDetails::default()
        },
        warnings: vec![DEPENDENCY_NOTE.to_string()],
    })
}
