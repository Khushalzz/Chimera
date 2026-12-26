//! PE32 / PE32+ inspection.
//!
//! Header validation mirrors `chimera.metadata._pe`; DLL import names come
//! from the maintained `goblin` crate. Delay-load imports are not parsed by
//! goblin, which is recorded in `details.dependency_source`.

use crate::gfx::graphics_apis;
use crate::limits::{Bytes, Limits, MAX_DEPENDENCIES, MAX_METADATA_STRING};
use chimera_core::{
    Arch, BinaryKind, ChimeraError, DescriptorCounts, Endianness, ExecutableFormat,
    InspectionDetails, OperatingSystem, Result, TargetSpec,
};
use goblin::pe::PE;

use crate::elf::DEPENDENCY_NOTE;

/// Maximum PE header offset accepted (16 MiB), mirroring Python.
const MAX_PE_OFFSET: usize = 16 * 1024 * 1024;

struct PeHeader {
    arch: Arch,
    abi: String,
    bits: u16,
    entry_rva: u32,
    is_dll: bool,
}

/// Inspect a PE image. `bytes` must already start with `MZ`.
pub fn inspect(bytes: &[u8], limits: &Limits) -> Result<TargetSpec> {
    let header = validate_header(bytes)?;
    let target_os = if header.abi.starts_with("Windows ") {
        Some(OperatingSystem::Windows)
    } else if header.abi.starts_with("EFI ") {
        Some(OperatingSystem::Uefi)
    } else {
        None
    };
    let kind = if header.is_dll {
        BinaryKind::Dll
    } else {
        BinaryKind::Executable
    };

    let mut details = InspectionDetails {
        entry_point: Some(header.entry_rva as u64),
        ..InspectionDetails::default()
    };
    let mut warnings: Vec<String> = Vec::new();
    let mut dependencies: Option<Vec<String>> = None;

    if bytes.len() > limits.max_pe_import_scan {
        warnings.push("PE import scan omitted: file exceeds 256 MiB limit".to_string());
        details.dependency_source = Some("unavailable".to_string());
    } else {
        match PE::parse(bytes) {
            Ok(pe) => {
                let mut deps: Vec<String> = Vec::new();
                let mut truncated = false;
                for library in &pe.libraries {
                    if deps.len() >= MAX_DEPENDENCIES {
                        truncated = true;
                        break;
                    }
                    if library.is_empty() || library.len() > MAX_METADATA_STRING {
                        return Err(ChimeraError::malformed("invalid PE DLL import name"));
                    }
                    // DLL names are case-insensitive on Windows.
                    let name = library.to_ascii_lowercase();
                    if !deps.contains(&name) {
                        deps.push(name);
                    }
                }
                if truncated {
                    warnings
                        .push("PE import scan incomplete: too many import descriptors".to_string());
                    details.dependency_source = Some("unavailable".to_string());
                } else {
                    details.descriptor_counts = Some(DescriptorCounts {
                        import: deps.len(),
                        delay_import: 0,
                    });
                    details.dependency_source = Some(
                        "goblin PE import table (normal imports; delay-load imports not parsed)"
                            .to_string(),
                    );
                    dependencies = Some(deps);
                }
            }
            Err(err) => {
                warnings.push(format!("PE DLL import scan incomplete: {err}"));
                details.dependency_source = Some("unavailable".to_string());
            }
        }
    }

    let graphics = graphics_apis(dependencies.as_deref());
    warnings.push(DEPENDENCY_NOTE.to_string());

    Ok(TargetSpec {
        format: ExecutableFormat::Pe,
        architectures: vec![header.arch],
        abi: header.abi,
        kind,
        bits: Some(header.bits),
        endian: Some(Endianness::Little),
        target_os,
        interpreter: None,
        dependencies,
        graphics_apis: graphics,
        package_name: None,
        native_abis: None,
        platforms: Vec::new(),
        details,
        warnings,
    })
}

/// Strict PE/DOS-header validation mirroring `chimera.metadata._pe`.
fn validate_header(bytes: &[u8]) -> Result<PeHeader> {
    let data = Bytes::new(bytes);
    let size = bytes.len();
    if size < 64 {
        return Err(ChimeraError::malformed("metadata range outside file"));
    }
    let peoff = data.u32(0x3c, true)? as usize;
    if !(64..=MAX_PE_OFFSET).contains(&peoff) {
        return Err(ChimeraError::malformed("invalid PE header offset"));
    }
    let coff = data.range(peoff, 24)?;
    if &coff[..4] != b"PE\0\0" {
        return Err(ChimeraError::malformed("invalid PE signature"));
    }
    let machine = data.u16(peoff + 4, true)?;
    let sections = data.u16(peoff + 6, true)?;
    let opt_len = data.u16(peoff + 20, true)?;
    let characteristics = data.u16(peoff + 22, true)?;
    if !(1..=96).contains(&sections)
        || !(70..=4096).contains(&opt_len)
        || characteristics & 0x0002 == 0
    {
        return Err(ChimeraError::malformed("invalid PE image header"));
    }
    let opt_off = peoff + 24;
    let opt = data.range(opt_off, opt_len as usize)?;
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    if magic != 0x10b && magic != 0x20b {
        return Err(ChimeraError::malformed("unsupported PE optional header"));
    }
    let bits: u16 = if magic == 0x10b { 32 } else { 64 };
    let minimum_opt = if bits == 32 { 96usize } else { 112usize };
    let section_table_end = opt_off
        .checked_add(opt_len as usize)
        .and_then(|start| start.checked_add(sections as usize * 40))
        .ok_or_else(|| ChimeraError::malformed("truncated PE image/section headers"))?;
    if (opt_len as usize) < minimum_opt || section_table_end > size {
        return Err(ChimeraError::malformed(
            "truncated PE image/section headers",
        ));
    }

    let (arch, expected) = match machine {
        0x14c => (Arch::X86, Some(32)),
        0x8664 => (Arch::X86_64, Some(64)),
        0x1c4 => (Arch::Arm, Some(32)),
        0xaa64 => (Arch::Aarch64, Some(64)),
        0x5064 => (Arch::Riscv64, Some(64)),
        other => (Arch::Unknown(format!("unknown-pe-{other}")), None),
    };
    if let Some(expected) = expected {
        if expected != bits {
            return Err(ChimeraError::malformed("PE architecture/class mismatch"));
        }
    }

    let subsystem = data.u16(opt_off + 68, true)?;
    let abi = match subsystem {
        1 => "Windows native subsystem hint".to_string(),
        2 => "Windows GUI hint".to_string(),
        3 => "Windows console hint".to_string(),
        10 => "EFI application hint".to_string(),
        11 => "EFI boot-service driver hint".to_string(),
        12 => "EFI runtime driver hint".to_string(),
        other => format!("PE subsystem {other}"),
    };
    // AddressOfEntryPoint is at optional-header offset 16 for PE32 and PE32+.
    let entry_rva = data.u32(opt_off + 16, true)?;
    Ok(PeHeader {
        arch,
        abi,
        bits,
        entry_rva,
        is_dll: characteristics & 0x2000 != 0,
    })
}
