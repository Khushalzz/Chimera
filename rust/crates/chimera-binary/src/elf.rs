//! ELF32/ELF64 inspection (both byte orders).
//!
//! Header validation mirrors `chimera.metadata._elf` so malformed inputs are
//! rejected identically, then the maintained `goblin` crate performs the
//! structural parse. An ELF container is never treated as proof of Linux
//! compatibility: `target_os` is only set from OSABI or conventional
//! interpreter hints.

use crate::gfx::graphics_apis;
use crate::limits::{Bytes, MAX_DEPENDENCIES, MAX_METADATA_STRING};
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
    let mut warnings: Vec<String> = Vec::new();
    let facts = match supplemental(bytes, &header) {
        Ok(facts) => Some(facts),
        Err(err) => {
            // Mirror the Python inspector: base metadata is valid, but a
            // supplemental failure becomes an explicit warning rather than a
            // rejection of the whole file.
            warnings.push(format!(
                "supplemental inspection incomplete: {}",
                err.message
            ));
            None
        }
    };

    let (interpreter, dependencies, graphics, details, target_os) = match facts {
        Some(facts) => {
            let dependencies = if facts.has_dynamic {
                Some(facts.dependencies)
            } else {
                Some(Vec::new())
            };
            let graphics = graphics_apis(dependencies.as_deref());
            let target_os = if header.abi.contains("GNU/Linux hint") {
                Some(OperatingSystem::Linux)
            } else if header.abi.contains("FreeBSD hint") {
                Some(OperatingSystem::Freebsd)
            } else if let Some(interp) = &facts.interpreter {
                // OSABI 0 does not identify an OS; only conventional interpreter
                // names hint at one.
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
            let details = InspectionDetails {
                interpreter_status: Some(
                    if facts.interpreter.is_some() {
                        "present"
                    } else {
                        "absent"
                    }
                    .to_string(),
                ),
                dependency_source: Some(
                    if facts.has_dynamic {
                        "PT_DYNAMIC/DT_NEEDED"
                    } else {
                        "no PT_DYNAMIC"
                    }
                    .to_string(),
                ),
                entry_point: facts.entry,
                ..InspectionDetails::default()
            };
            (
                facts.interpreter,
                dependencies,
                graphics,
                details,
                target_os,
            )
        }
        None => (None, None, None, InspectionDetails::default(), None),
    };
    warnings.push(DEPENDENCY_NOTE.to_string());

    Ok(TargetSpec {
        format: ExecutableFormat::Elf,
        architectures: vec![header.arch],
        abi: header.abi,
        kind: header.kind,
        bits: Some(header.bits),
        endian: Some(header.endian),
        target_os,
        interpreter,
        dependencies,
        graphics_apis: graphics,
        package_name: None,
        native_abis: None,
        platforms: Vec::new(),
        details,
        warnings,
    })
}

struct ElfHeader {
    arch: Arch,
    abi: String,
    kind: BinaryKind,
    bits: u16,
    endian: Endianness,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
}

struct ElfFacts {
    interpreter: Option<String>,
    dependencies: Vec<String>,
    has_dynamic: bool,
    entry: Option<u64>,
}

const MAX_DYNAMIC_TABLE: u64 = 16 * 1024 * 1024;

fn read_u32(raw: &[u8], little: bool) -> u32 {
    let bytes = [raw[0], raw[1], raw[2], raw[3]];
    if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

fn read_u64(raw: &[u8], little: bool) -> u64 {
    let bytes = [
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ];
    if little {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    }
}

/// Python `_cstring` semantics on an in-memory table.
fn cstring(table: &[u8], offset: usize) -> Result<String> {
    if offset >= table.len() {
        return Err(ChimeraError::malformed("invalid string-table index"));
    }
    let limit = table
        .len()
        .min(offset.saturating_add(MAX_METADATA_STRING + 1));
    let window = &table[offset..limit];
    let Some(end) = window.iter().position(|byte| *byte == 0) else {
        return Err(ChimeraError::malformed(
            "unterminated/oversized metadata string",
        ));
    };
    if end == 0 {
        return Err(ChimeraError::malformed("empty metadata string"));
    }
    Ok(crate::limits::decode_lossy(&window[..end]))
}

/// Bounded supplemental ELF facts, mirroring `chimera.artifact_inspection._elf`.
///
/// `goblin` performs the maintained structural parse; the dynamic-table
/// checks are explicit so invalid DT_STRTAB/DT_STRSZ combinations produce the
/// same explicit warnings as the Python inspector instead of parser-specific
/// errors or unchecked dependency names.
fn supplemental(bytes: &[u8], header: &ElfHeader) -> Result<ElfFacts> {
    let data = Bytes::new(bytes);
    let size = bytes.len() as u64;
    let little = header.endian == Endianness::Little;
    let is32 = header.bits == 32;
    let entry_size = if is32 { 32usize } else { 56usize };
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut interpreter: Option<String> = None;
    let mut dynamic: Option<(u64, u64)> = None;

    for index in 0..header.phnum as usize {
        let base = (header.phoff as usize)
            .checked_add(index.saturating_mul(header.phentsize as usize))
            .ok_or_else(|| ChimeraError::malformed("metadata range outside file"))?;
        let block = data.range(base, entry_size)?;
        let (kind, offset, vaddr, filesz, memsz) = if is32 {
            (
                read_u32(&block[0..4], little) as u64,
                read_u32(&block[4..8], little) as u64,
                read_u32(&block[8..12], little) as u64,
                read_u32(&block[16..20], little) as u64,
                read_u32(&block[20..24], little) as u64,
            )
        } else {
            (
                read_u32(&block[0..4], little) as u64,
                read_u64(&block[8..16], little),
                read_u64(&block[16..24], little),
                read_u64(&block[32..40], little),
                read_u64(&block[40..48], little),
            )
        };
        if !matches!(kind, 1..=3) {
            continue;
        }
        if offset > size || filesz > size - offset || (kind == 1 && filesz > memsz) {
            return Err(ChimeraError::malformed(
                "ELF program segment exceeds file/memory",
            ));
        }
        match kind {
            1 => loads.push((vaddr, offset, filesz)),
            3 => {
                if interpreter.is_some() || !(2..=MAX_METADATA_STRING as u64).contains(&filesz) {
                    return Err(ChimeraError::malformed("invalid/multiple PT_INTERP"));
                }
                let (off, len) = (offset as usize, filesz as usize);
                let raw = data.range(off, len)?;
                if raw.last() != Some(&0) || raw[..len - 1].contains(&0) {
                    return Err(ChimeraError::malformed("malformed PT_INTERP string"));
                }
                interpreter = Some(crate::limits::decode_lossy(&raw[..len - 1]));
            }
            _ => {
                if dynamic.is_some() {
                    return Err(ChimeraError::malformed("multiple PT_DYNAMIC segments"));
                }
                dynamic = Some((offset, filesz));
            }
        }
    }

    let mut dependencies: Vec<String> = Vec::new();
    if let Some((dyn_off, dyn_extent)) = dynamic {
        let entry_size: u64 = if is32 { 8 } else { 16 };
        if dyn_extent < entry_size || dyn_extent % entry_size != 0 || dyn_extent > MAX_DYNAMIC_TABLE
        {
            return Err(ChimeraError::malformed(
                "invalid/oversized PT_DYNAMIC segment",
            ));
        }
        let raw = data.range(dyn_off as usize, dyn_extent as usize)?;
        let mut needed: Vec<u64> = Vec::new();
        let mut strtab: Option<u64> = None;
        let mut strsz: Option<u64> = None;
        let mut terminated = false;
        for chunk in raw.chunks_exact(entry_size as usize) {
            let tag: i64 = if is32 {
                read_u32(&chunk[0..4], little) as i32 as i64
            } else {
                read_u64(&chunk[0..8], little) as i64
            };
            let value: u64 = if is32 {
                read_u32(&chunk[4..8], little) as u64
            } else {
                read_u64(&chunk[8..16], little)
            };
            if tag == 0 {
                terminated = true;
                break;
            }
            match tag {
                1 => {
                    if needed.len() >= MAX_DEPENDENCIES {
                        return Err(ChimeraError::malformed("too many DT_NEEDED entries"));
                    }
                    needed.push(value);
                }
                5 => {
                    if strtab.is_some_and(|existing| existing != value) {
                        return Err(ChimeraError::malformed("inconsistent DT_STRTAB"));
                    }
                    strtab = Some(value);
                }
                10 => {
                    if strsz.is_some_and(|existing| existing != value) {
                        return Err(ChimeraError::malformed("inconsistent DT_STRSZ"));
                    }
                    strsz = Some(value);
                }
                _ => {}
            }
        }
        if !terminated {
            return Err(ChimeraError::malformed("PT_DYNAMIC has no DT_NULL"));
        }
        if !needed.is_empty() {
            let (strtab, strsz) = match (strtab, strsz) {
                (Some(table), Some(extent)) if (1..=MAX_DYNAMIC_TABLE).contains(&extent) => {
                    (table, extent)
                }
                _ => {
                    return Err(ChimeraError::malformed(
                        "missing/oversized dynamic string table",
                    ))
                }
            };
            let mut offsets: Vec<u64> = loads
                .iter()
                .filter_map(|(vaddr, offset, extent)| {
                    if *vaddr <= strtab
                        && strtab - *vaddr <= *extent
                        && strsz <= *extent - (strtab - *vaddr)
                    {
                        Some(offset.saturating_add(strtab - *vaddr))
                    } else {
                        None
                    }
                })
                .collect();
            offsets.sort_unstable();
            offsets.dedup();
            if offsets.len() != 1 {
                return Err(ChimeraError::malformed(
                    "dynamic string table is not uniquely file-backed",
                ));
            }
            let strings = data.range(offsets[0] as usize, strsz as usize)?;
            for item in needed {
                let off = usize::try_from(item)
                    .map_err(|_| ChimeraError::malformed("invalid string-table index"))?;
                let name = cstring(strings, off)?;
                if !dependencies.contains(&name) {
                    dependencies.push(name);
                }
            }
        }
    }

    // Maintained parser: validates the loadable structure and provides the
    // entry virtual address; dependency facts above stay Python-compatible.
    let elf = Elf::parse(bytes).map_err(|err| {
        ChimeraError::malformed(format!("ELF parse failed: {err}")).with_detail("ELF")
    })?;
    Ok(ElfFacts {
        interpreter,
        dependencies,
        has_dynamic: dynamic.is_some(),
        entry: (elf.entry != 0).then_some(elf.entry),
    })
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
        return Err(ChimeraError::malformed("invalid or unsupported ELF header"));
    }
    let size = bytes.len() as u64;
    if phnum > 4096 {
        return Err(ChimeraError::malformed(
            "oversized ELF program-header table",
        ));
    }
    if phnum > 0 {
        let table_bytes = phnum as u64 * phentsize as u64;
        if phoff < ehsize as u64
            || phentsize != expected_phentsize
            || phoff > size
            || table_bytes > size - phoff
        {
            return Err(ChimeraError::malformed("invalid ELF program header table"));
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
            return Err(ChimeraError::malformed("ELF architecture/class mismatch"));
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
        phoff,
        phentsize,
        phnum,
    })
}
