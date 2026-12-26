//! ELF32/ELF64 inspection (both byte orders).
//!
//! Header validation mirrors `chimera.metadata._elf` so malformed inputs are
//! rejected identically, then the maintained `goblin` crate performs the
//! structural parse. An ELF container is never treated as proof of Linux
//! compatibility: `target_os` is only set from OSABI or conventional
//! interpreter hints.

use crate::gfx::graphics_apis;
use crate::limits::{Bytes, MAX_DEPENDENCIES, MAX_METADATA_STRING, MAX_TABLE_ENTRIES};
use chimera_core::{
    Arch, BinaryKind, ChimeraError, Endianness, ExecutableFormat, InspectionDetails,
    OperatingSystem, Result, TargetSpec,
};
use goblin::elf::Elf;

/// Final warning appended to every successful inspection.
pub const DEPENDENCY_NOTE: &str =
    "Direct dependency/graphics fingerprint only; dynamic and transitive use can be absent";

/// Inspect an ELF image after its magic has been recognised.
pub fn inspect(bytes: &[u8]) -> Result<TargetSpec> {
    let header = validate_header(bytes)?;
    let elf = Elf::parse(bytes).map_err(|err| {
        ChimeraError::malformed(format!("ELF parse failed: {err}")).with_detail("ELF")
    })?;

    let has_pt_dynamic = elf.program_headers.iter().any(|ph| ph.p_type == 2);
    let interpreter = match elf.interpreter {
        Some(value) => Some(bounded_string(value)?),
        None => None,
    };
    let mut dependencies: Vec<String> = Vec::new();
    if has_pt_dynamic {
        for library in &elf.libraries {
            if dependencies.len() >= MAX_DEPENDENCIES {
                return Err(ChimeraError::malformed("too many DT_NEEDED entries"));
            }
            let library = bounded_string(library)?;
            if !dependencies.contains(&library) {
                dependencies.push(library);
            }
        }
    }
    let graphics = graphics_apis(Some(&dependencies));

    let target_os = if header.abi.contains("GNU/Linux hint") {
        Some(OperatingSystem::Linux)
    } else if header.abi.contains("FreeBSD hint") {
        Some(OperatingSystem::Freebsd)
    } else if let Some(interp) = &interpreter {
        // OSABI 0 does not identify an OS; only conventional interpreter names hint.
        let loader = interp.rsplit('/').next().unwrap_or(interp);
        if loader.starts_with("ld-linux") || loader.starts_with("ld-musl") {
            Some(OperatingSystem::Linux)
        } else if loader == "ld-elf.so.1" {
            Some(OperatingSystem::Freebsd)
        } else {
            None
        }
    } else {
        None
    };

    Ok(TargetSpec {
        format: ExecutableFormat::Elf,
        architectures: vec![header.arch],
        abi: header.abi,
        kind: header.kind,
        bits: Some(header.bits),
        endian: Some(header.endian),
        target_os,
        interpreter: interpreter.clone(),
        dependencies: Some(dependencies),
        graphics_apis: graphics,
        package_name: None,
        native_abis: None,
        platforms: Vec::new(),
        details: InspectionDetails {
            interpreter_status: Some(
                if interpreter.is_some() { "present" } else { "absent" }.to_string(),
            ),
            dependency_source: Some(
                if has_pt_dynamic {
                    "PT_DYNAMIC/DT_NEEDED"
                } else {
                    "no PT_DYNAMIC"
                }
                .to_string(),
            ),
            ..InspectionDetails::default()
        },
        warnings: vec![DEPENDENCY_NOTE.to_string()],
    })
}

struct ElfHeader {
    arch: Arch,
    abi: String,
    kind: BinaryKind,
    bits: u16,
    endian: Endianness,
}

/// Strict ELF identification/header/table validation (mirrors Python).
fn validate_header(bytes: &[u8]) -> Result<ElfHeader> {
    let data = Bytes::new(bytes);
    let ident = data
        .range(0, 16)
        .map_err(|_| ChimeraError::malformed("invalid ELF identification"))?;
    if (ident[4] != 1 && ident[4] != 2) || (ident[5] != 1 && ident[5] != 2) || ident[6] != 1 {
        return Err(ChimeraError::malformed("invalid ELF identification"));
    }
    let bits: u16 = if ident[4] == 1 { 32 } else { 64 };
    let little = ident[5] == 1;
    let endian = if little {
        Endianness::Little
    } else {
        Endianness::Big
    };
    let is32 = bits == 32;
    let expected_ehsize: u16 = if is32 { 52 } else { 64 };
    let expected_phentsize: u16 = if is32 { 32 } else { 56 };
    let expected_shentsize: u16 = if is32 { 40 } else { 64 };

    let e_type = data.u16(16, little)?;
    let machine = data.u16(18, little)?;
    let e_version = data.u32(20, little)?;
    let (phoff, shoff): (u64, u64) = if is32 {
        (data.u32(28, little)? as u64, data.u32(32, little)? as u64)
    } else {
        (data.u64(32, little)?, data.u64(40, little)?)
    };
    let (ehsize, phentsize, phnum, shentsize, shnum) = if is32 {
        (
            data.u16(40, little)?,
            data.u16(42, little)?,
            data.u16(44, little)?,
            data.u16(46, little)?,
            data.u16(48, little)?,
        )
    } else {
        (
            data.u16(52, little)?,
            data.u16(54, little)?,
            data.u16(56, little)?,
            data.u16(58, little)?,
            data.u16(60, little)?,
        )
    };

    if e_version != 1 || ehsize != expected_ehsize || !(1..=4).contains(&e_type) {
        return Err(ChimeraError::malformed(
            "invalid or unsupported ELF header",
        ));
    }
    let size = bytes.len() as u64;
    if phnum == 0xffff || phnum as usize > MAX_TABLE_ENTRIES {
        return Err(ChimeraError::malformed(
            "invalid ELF program header table",
        ));
    }
    if phnum > 0 {
        let table_bytes = phnum as u64 * phentsize as u64;
        if phoff < ehsize as u64
            || phentsize != expected_phentsize
            || phoff > size
            || table_bytes > size - phoff
        {
            return Err(ChimeraError::malformed(
                "invalid ELF program header table",
            ));
        }
    }
    if shoff != 0 {
        let table_bytes = shnum as u64 * shentsize as u64;
        if shnum == 0
            || shoff < ehsize as u64
            || shentsize != expected_shentsize
            || shoff > size
            || table_bytes > size - shoff
        {
            return Err(ChimeraError::malformed("invalid ELF section table"));
        }
    }
    if shoff == 0 && shnum != 0 {
        return Err(ChimeraError::malformed("ELF section table missing"));
    }

    let (arch, expected_bits) = match machine {
        3 => (Arch::X86, Some(32)),
        8 => (Arch::Mips, None),
        20 => (Arch::Ppc, Some(32)),
        21 => (Arch::Ppc64, Some(64)),
        22 => (Arch::S390x, Some(64)),
        40 => (Arch::Arm, Some(32)),
        62 => (Arch::X86_64, Some(64)),
        183 => (Arch::Aarch64, Some(64)),
        243 => (Arch::Riscv64, None),
        258 => (Arch::Loongarch64, Some(64)),
        other => (Arch::Unknown(format!("unknown-elf-{other}")), None),
    };
    if let Some(expected) = expected_bits {
        if expected != bits {
            return Err(ChimeraError::malformed(
                "ELF architecture/class mismatch",
            ));
        }
    }
    // Narrow architecture identifiers exactly as the Python inspector does.
    let arch = match machine {
        243 => {
            if bits == 32 {
                Arch::Riscv32
            } else {
                Arch::Riscv64
            }
        }
        8 => match (bits, little) {
            (32, false) => Arch::Mips,
            (32, true) => Arch::Mipsel,
            (64, false) => Arch::Mips64,
            _ => Arch::Mips64el,
        },
        21 if little => Arch::Ppc64le,
        _ => arch,
    };
    let abi = match ident[7] {
        0 => "System V (OS unspecified)".to_string(),
        3 => "GNU/Linux hint".to_string(),
        9 => "FreeBSD hint".to_string(),
        other => format!("ELF OSABI {other}"),
    };
    let kind = match e_type {
        1 => BinaryKind::Relocatable,
        2 => BinaryKind::Executable,
        3 => BinaryKind::SharedObjectOrPie,
        _ => BinaryKind::CoreDump,
    };
    Ok(ElfHeader {
        arch,
        abi,
        kind,
        bits,
        endian,
    })
}

/// Bound an external string (interpreter/dylib) to the metadata cap.
fn bounded_string(value: &str) -> Result<String> {
    if value.is_empty() || value.len() > MAX_METADATA_STRING {
        return Err(ChimeraError::malformed(
            "unterminated/oversized metadata string",
        ));
    }
    Ok(value.to_string())
}
