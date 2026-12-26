//! Mach-O inspection: thin 32/64-bit images and universal (fat) binaries.
//!
//! Slice bounds and alignment are validated here; `goblin` performs the
//! structural parse and load-command decoding.

use crate::gfx::graphics_apis;
use crate::limits::{
    decode_lossy, Bytes, MAX_DEPENDENCIES, MAX_MACH_LOAD_COMMANDS, MAX_METADATA_STRING,
};
use chimera_core::{
    Arch, BinaryKind, ChimeraError, Endianness, ExecutableFormat, InspectionDetails, MachSlice,
    OperatingSystem, Result, TargetSpec,
};
use goblin::mach::load_command::CommandVariant;
use goblin::mach::{Mach, MachO};

use crate::elf::DEPENDENCY_NOTE;

/// Thin Mach-O magic bytes mapped to (little-endian, bits).
pub(crate) fn thin_magic(magic: &[u8]) -> Option<(bool, u16)> {
    match magic {
        [0xfe, 0xed, 0xfa, 0xce] => Some((false, 32)),
        [0xce, 0xfa, 0xed, 0xfe] => Some((true, 32)),
        [0xfe, 0xed, 0xfa, 0xcf] => Some((false, 64)),
        [0xcf, 0xfa, 0xed, 0xfe] => Some((true, 64)),
        _ => None,
    }
}

/// Universal (fat) Mach-O magic bytes mapped to (little-endian, 64-bit table).
pub(crate) fn fat_magic(magic: &[u8]) -> Option<(bool, bool)> {
    match magic {
        [0xca, 0xfe, 0xba, 0xbe] => Some((false, false)),
        [0xbe, 0xba, 0xfe, 0xca] => Some((true, false)),
        [0xca, 0xfe, 0xba, 0xbf] => Some((false, true)),
        [0xbf, 0xba, 0xfe, 0xca] => Some((true, true)),
        _ => None,
    }
}

/// Mach cpu type → (architecture identifier, expected bitness).
fn mach_arch(cpu: u32) -> (Arch, Option<u16>) {
    match cpu {
        7 => (Arch::X86, Some(32)),
        0x0100_0007 => (Arch::X86_64, Some(64)),
        12 => (Arch::Arm, Some(32)),
        0x0100_000c => (Arch::Aarch64, Some(64)),
        18 => (Arch::Ppc, Some(32)),
        0x0100_0012 => (Arch::Ppc64, Some(64)),
        other => (Arch::Unknown(format!("unknown-mach-{other}")), None),
    }
}

fn platform_name(id: u32) -> String {
    match id {
        1 => "macos".to_string(),
        2 => "ios".to_string(),
        3 => "tvos".to_string(),
        4 => "watchos".to_string(),
        5 => "bridgeos".to_string(),
        6 => "mac-catalyst".to_string(),
        7 => "ios-simulator".to_string(),
        8 => "tvos-simulator".to_string(),
        9 => "watchos-simulator".to_string(),
        10 => "driverkit".to_string(),
        11 => "visionos".to_string(),
        12 => "visionos-simulator".to_string(),
        other => format!("unknown-{other}"),
    }
}

fn format_version(version: u32) -> String {
    format!(
        "{}.{}.{}",
        version >> 16,
        (version >> 8) & 0xff,
        version & 0xff
    )
}

fn file_kind(filetype: u32) -> BinaryKind {
    match filetype {
        1 => BinaryKind::MachObject,
        2 => BinaryKind::Executable,
        6 => BinaryKind::Dylib,
        8 => BinaryKind::Bundle,
        other => BinaryKind::MachFileType(other),
    }
}

struct SliceFacts {
    arch: Arch,
    cpu: u32,
    slice: MachSlice,
    entry: u64,
}

/// Read an `lc_str` (offset from the load-command start to a NUL-terminated
/// string bounded by `cmdsize`).
fn read_lc_string(
    bytes: &[u8],
    cmd_start: usize,
    cmd_size: usize,
    str_offset: usize,
) -> Result<String> {
    let bad = || ChimeraError::malformed("invalid Mach-O load command string");
    let cmd_end = cmd_start.checked_add(cmd_size).ok_or_else(bad)?;
    if cmd_size < 12 || str_offset < 12 || str_offset >= cmd_size || cmd_end > bytes.len() {
        return Err(bad());
    }
    let start = cmd_start + str_offset;
    let limit = cmd_end.min(start.saturating_add(MAX_METADATA_STRING + 1));
    let window = &bytes[start..limit];
    let end = window
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| ChimeraError::malformed("unterminated/oversized metadata string"))?;
    if end == 0 {
        return Err(ChimeraError::malformed("empty metadata string"));
    }
    Ok(decode_lossy(&window[..end]))
}

/// Validate and parse one thin Mach-O image starting at `offset`.
fn slice_facts(bytes: &[u8], offset: usize) -> Result<SliceFacts> {
    let magic = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| ChimeraError::malformed("invalid Mach-O slice"))?;
    let (_little, bits) =
        thin_magic(magic).ok_or_else(|| ChimeraError::malformed("invalid Mach-O slice"))?;
    let macho = MachO::parse(bytes, offset).map_err(|err| {
        ChimeraError::malformed(format!("Mach-O parse failed: {err}")).with_detail("Mach-O")
    })?;
    if macho.load_commands.len() > MAX_MACH_LOAD_COMMANDS {
        return Err(ChimeraError::malformed(
            "invalid Mach-O load command bounds",
        ));
    }
    let cpu = macho.header.cputype;
    let (arch, expected) = mach_arch(cpu);
    if let Some(expected) = expected {
        if expected != bits {
            return Err(ChimeraError::malformed(
                "Mach-O architecture/class mismatch",
            ));
        }
    }
    if (macho.is_64 && bits != 64) || (!macho.is_64 && bits != 32) {
        return Err(ChimeraError::malformed(
            "Mach-O architecture/class mismatch",
        ));
    }

    let mut platforms: Vec<String> = Vec::new();
    let mut minimum_os: Option<String> = None;
    let mut interpreter: Option<String> = None;
    for load_command in &macho.load_commands {
        match &load_command.command {
            CommandVariant::BuildVersion(command) => {
                let name = platform_name(command.platform);
                if !platforms.contains(&name) {
                    platforms.push(name);
                }
                minimum_os = Some(format_version(command.minos));
            }
            CommandVariant::VersionMinMacosx(command) => {
                push_platform(&mut platforms, "macos");
                minimum_os = Some(format_version(command.version));
            }
            CommandVariant::VersionMinIphoneos(command) => {
                push_platform(&mut platforms, "ios");
                minimum_os = Some(format_version(command.version));
            }
            CommandVariant::VersionMinTvos(command) => {
                push_platform(&mut platforms, "tvos");
                minimum_os = Some(format_version(command.version));
            }
            CommandVariant::VersionMinWatchos(command) => {
                push_platform(&mut platforms, "watchos");
                minimum_os = Some(format_version(command.version));
            }
            CommandVariant::LoadDylinker(command) => {
                if interpreter.is_some() {
                    return Err(ChimeraError::malformed(
                        "multiple LC_LOAD_DYLINKER commands",
                    ));
                }
                // `LcStr` is a byte offset from the start of the load command
                // to a NUL-terminated string inside the command's `cmdsize`.
                let start = load_command.offset;
                let size = command.cmdsize as usize;
                let str_offset = command.name as usize;
                let name = read_lc_string(bytes, start, size, str_offset)?;
                interpreter = Some(name);
            }
            _ => {}
        }
    }
    let mut dependencies: Vec<String> = Vec::new();
    for library in &macho.libs {
        // goblin seeds `libs` with the synthetic entry "self" to stand for
        // LC_ID_DYLIB; it is not a dependency and Python never reports it.
        if *library == "self" {
            continue;
        }
        if dependencies.len() >= MAX_DEPENDENCIES {
            return Err(ChimeraError::malformed("too many Mach-O dylib entries"));
        }
        if library.is_empty() || library.len() > MAX_METADATA_STRING {
            return Err(ChimeraError::malformed(
                "unterminated/oversized metadata string",
            ));
        }
        let library = library.to_string();
        if !dependencies.contains(&library) {
            dependencies.push(library);
        }
    }
    Ok(SliceFacts {
        arch: arch.clone(),
        cpu,
        slice: MachSlice {
            arch: arch.clone(),
            platforms,
            minimum_os,
            interpreter,
            dependencies,
        },
        entry: macho.entry,
    })
}

fn push_platform(platforms: &mut Vec<String>, name: &str) {
    if !platforms.iter().any(|existing| existing == name) {
        platforms.push(name.to_string());
    }
}

/// Inspect a thin or universal Mach-O image.
pub fn inspect(bytes: &[u8]) -> Result<TargetSpec> {
    let magic = bytes
        .get(0..4)
        .ok_or_else(|| ChimeraError::malformed("metadata range outside file"))?;

    if let Some((little, bits)) = thin_magic(magic) {
        let facts = slice_facts(bytes, 0)?;
        let target_os = single_platform_os(bytes, std::slice::from_ref(&facts.slice));
        let interpreter = facts.slice.interpreter.clone();
        let dependencies = facts.slice.dependencies.clone();
        let graphics = graphics_apis(Some(&dependencies));
        let platforms = facts.slice.platforms.clone();
        return Ok(TargetSpec {
            format: ExecutableFormat::MachO,
            architectures: vec![facts.arch],
            abi: "Darwin family (OS unspecified)".to_string(),
            kind: file_kind(read_filetype(bytes, 0, little, bits)?),
            bits: Some(bits),
            endian: Some(if little {
                Endianness::Little
            } else {
                Endianness::Big
            }),
            target_os,
            interpreter,
            dependencies: Some(dependencies),
            graphics_apis: graphics,
            package_name: None,
            native_abis: None,
            platforms,
            details: InspectionDetails {
                dependency_source: Some(
                    "Mach-O LC_LOAD_DYLIB family (union; see slices)".to_string(),
                ),
                slices: Some(vec![facts.slice]),
                entry_point: if facts.entry != 0 {
                    Some(facts.entry)
                } else {
                    None
                },
                ..InspectionDetails::default()
            },
            warnings: vec![DEPENDENCY_NOTE.to_string()],
        });
    }

    let (little, fat64) =
        fat_magic(magic).ok_or_else(|| ChimeraError::unrecognized("unrecognized binary format"))?;
    let count = {
        let data = Bytes::new(bytes);
        data.u32(4, little)? as usize
    };
    if !(1..=32).contains(&count) {
        return Err(ChimeraError::malformed(
            "invalid Mach universal slice count",
        ));
    }
    let multi = match Mach::parse(bytes).map_err(|err| {
        ChimeraError::malformed(format!("Mach-O parse failed: {err}")).with_detail("Mach-O")
    })? {
        Mach::Fat(multi) => multi,
        Mach::Binary(_) => {
            return Err(ChimeraError::malformed(
                "Mach universal header does not describe slices",
            ))
        }
    };

    let entry_size: usize = if fat64 { 32 } else { 20 };
    let table_end = 8 + count * entry_size;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut slices: Vec<MachSlice> = Vec::new();
    let mut architectures: Vec<Arch> = Vec::new();
    let mut arch_raw: Vec<(Arch, u32)> = Vec::new();

    for arch in multi.iter_arches() {
        let arch = arch.map_err(|err| {
            ChimeraError::malformed(format!("invalid Mach universal slice: {err}"))
        })?;
        let offset = arch.offset as u64;
        let extent = arch.size as u64;
        let end = offset
            .checked_add(extent)
            .ok_or_else(|| ChimeraError::malformed("invalid Mach universal slice bounds"))?;
        if offset < table_end as u64
            || extent < 28
            || end > bytes.len() as u64
            || arch.align > 31
            || offset & ((1u64 << arch.align) - 1) != 0
        {
            return Err(ChimeraError::malformed(
                "invalid Mach universal slice bounds",
            ));
        }
        let facts = slice_facts(bytes, arch.offset as usize)?;
        if facts.cpu != arch.cputype {
            return Err(ChimeraError::malformed("Mach universal CPU mismatch"));
        }
        ranges.push((offset, end));
        if !architectures.contains(&facts.arch) {
            architectures.push(facts.arch.clone());
        }
        arch_raw.push((facts.arch, facts.cpu));
        slices.push(facts.slice);
    }
    let mut sorted = ranges.clone();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(ChimeraError::malformed("overlapping Mach slices"));
    }

    let mut platforms: Vec<String> = Vec::new();
    for slice in &slices {
        for platform in &slice.platforms {
            if !platforms.contains(platform) {
                platforms.push(platform.clone());
            }
        }
    }
    let mut interpreters: Vec<&str> = Vec::new();
    for slice in &slices {
        if let Some(interpreter) = &slice.interpreter {
            if !interpreters.contains(&interpreter.as_str()) {
                interpreters.push(interpreter);
            }
        }
    }
    let interpreter = if interpreters.len() == 1 {
        Some(interpreters[0].to_string())
    } else {
        None
    };
    let mut dependencies: Vec<String> = Vec::new();
    for slice in &slices {
        for dependency in &slice.dependencies {
            if !dependencies.contains(dependency) {
                dependencies.push(dependency.clone());
            }
        }
    }
    let target_os = single_platform_os(bytes, &slices);
    let graphics = graphics_apis(Some(&dependencies));

    Ok(TargetSpec {
        format: ExecutableFormat::MachO,
        architectures,
        abi: "Darwin family (OS unspecified)".to_string(),
        kind: BinaryKind::MachUniversal,
        bits: None,
        endian: None,
        target_os,
        interpreter,
        dependencies: Some(dependencies),
        graphics_apis: graphics,
        package_name: None,
        native_abis: None,
        platforms,
        details: InspectionDetails {
            dependency_source: Some("Mach-O LC_LOAD_DYLIB family (union; see slices)".to_string()),
            slices: Some(slices),
            ..InspectionDetails::default()
        },
        warnings: vec![DEPENDENCY_NOTE.to_string()],
    })
}

/// The Python rule: `target_os` is known only when every slice declares at
/// least one platform and they all agree on one non-unknown platform.
fn single_platform_os(_bytes: &[u8], slices: &[MachSlice]) -> Option<OperatingSystem> {
    let mut union: Vec<&str> = Vec::new();
    for slice in slices {
        if slice.platforms.is_empty() {
            return None;
        }
        for platform in &slice.platforms {
            if !union.contains(&platform.as_str()) {
                union.push(platform);
            }
        }
    }
    if union.len() != 1 || union[0].starts_with("unknown-") {
        return None;
    }
    OperatingSystem::parse(union[0])
}

/// Read `filetype` from the Mach-O header at `offset` (used for thin images;
/// `goblin` exposes it on the parsed image, but the header fields are fixed).
fn read_filetype(bytes: &[u8], offset: usize, little: bool, _bits: u16) -> Result<u32> {
    let data = Bytes::new(bytes);
    data.u32(offset + 12, little)
}
