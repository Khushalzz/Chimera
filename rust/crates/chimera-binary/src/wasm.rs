//! WebAssembly core-module and component inspection.
//!
//! Structural section bounds mirror `chimera.wasm_backend.inspect_wasm`
//! (4 MiB header window, 1 MiB payload cap, 4096 sections); import/export and
//! memory facts come from the maintained `wasmparser` crate. Only WASI
//! modules have an external runtime route in Chimera.

use crate::limits::{Bytes, Limits, MAX_METADATA_STRING};
use chimera_core::{
    Arch, BinaryKind, ChimeraError, Endianness, ExecutableFormat, InspectionDetails, Result,
    TargetSpec, WasmDetails,
};
use wasmparser::{Parser, Payload};

use crate::elf::DEPENDENCY_NOTE;

const MAX_HEADER_BYTES: usize = 4 * 1024 * 1024;
const MAX_SECTIONS: usize = 4_096;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_IMPORTS: usize = 4_096;
const MAX_EXPORTS: usize = 4_096;
const MAX_MEMORIES: usize = 16;
const CORE_VERSION: u32 = 1;
const COMPONENT_VERSION: u32 = 0x0001_000d;

const WASI_P1_MODULES: [&str; 2] = ["wasi_snapshot_preview1", "wasi_unstable"];

const CORE_SECTION_NAMES: [&str; 14] = [
    "custom",
    "type",
    "import",
    "function",
    "table",
    "memory",
    "global",
    "export",
    "start",
    "element",
    "code",
    "data",
    "datacount",
    "tag",
];

/// Component-model section names (unknown ids are rendered `section-{id}`).
fn section_name(id: u8, core: bool) -> String {
    if core {
        return CORE_SECTION_NAMES
            .get(id as usize)
            .map(|name| (*name).to_string())
            .unwrap_or_else(|| format!("section-{id}"));
    }
    match id {
        0 => "custom".to_string(),
        1 => "core-module".to_string(),
        2 => "core-instance".to_string(),
        3 => "core-func".to_string(),
        4 => "core-value".to_string(),
        5 => "core-table".to_string(),
        6 => "core-memory".to_string(),
        7 => "core-global".to_string(),
        8 => "core-tag".to_string(),
        9 => "instance".to_string(),
        10 => "import".to_string(),
        11 => "export".to_string(),
        12 => "value".to_string(),
        13 => "component".to_string(),
        14 => "alias".to_string(),
        15 => "type".to_string(),
        16 => "canon".to_string(),
        17 => "start".to_string(),
        other => format!("section-{other}"),
    }
}

/// Inspect a WebAssembly module or component (magic `\0asm`).
pub fn inspect(bytes: &[u8], limits: &Limits) -> Result<TargetSpec> {
    limits.check_len(bytes.len())?;
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(ChimeraError::malformed(
            "not a WebAssembly module (missing \\0asm magic)",
        ));
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let core = match version {
        CORE_VERSION => true,
        COMPONENT_VERSION => false,
        other => {
            return Err(ChimeraError::malformed(format!(
                "unsupported WebAssembly version {other}"
            )))
        }
    };

    let mut warnings: Vec<String> = Vec::new();
    let window_len = bytes.len().min(MAX_HEADER_BYTES);
    let (sections, mut wasi_hint, stopped_early) =
        scan_sections(&bytes[..window_len], core, bytes.len() > MAX_HEADER_BYTES)?;
    if stopped_early {
        warnings.push("header inspection stopped at the bounded 4 MiB window".to_string());
    }

    let mut imports: Vec<String> = Vec::new();
    let mut exports: Vec<String> = Vec::new();
    let mut has_memory = false;
    let mut memory_min_pages: Option<u64> = None;
    let mut memory_max_pages: Option<u64> = None;

    // `wasmparser` re-checks section framing for both encodings; only core
    // module payloads contribute import/export/memory facts.
    let mut memory_count = 0usize;
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload
            .map_err(|err| ChimeraError::malformed(format!("WebAssembly parse failed: {err}")))?;
        if !core {
            continue;
        }
        match payload {
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import = import.map_err(|err| {
                        ChimeraError::malformed(format!("WebAssembly import parse failed: {err}"))
                    })?;
                    if imports.len() >= MAX_IMPORTS {
                        return Err(ChimeraError::malformed(
                            "import section exceeds bounded entry count",
                        ));
                    }
                    if import.module.len() > MAX_METADATA_STRING
                        || import.name.len() > MAX_METADATA_STRING
                    {
                        return Err(ChimeraError::malformed(
                            "WebAssembly name exceeds bounded length",
                        ));
                    }
                    if WASI_P1_MODULES.contains(&import.module)
                        || import.module.starts_with("wasi:")
                    {
                        wasi_hint = true;
                    }
                    imports.push(format!("{}.{}", import.module, import.name));
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|err| {
                        ChimeraError::malformed(format!("WebAssembly export parse failed: {err}"))
                    })?;
                    if exports.len() >= MAX_EXPORTS {
                        return Err(ChimeraError::malformed(
                            "export section exceeds bounded entry count",
                        ));
                    }
                    if export.name.len() > MAX_METADATA_STRING {
                        return Err(ChimeraError::malformed(
                            "WebAssembly name exceeds bounded length",
                        ));
                    }
                    exports.push(export.name.to_string());
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    let memory = memory.map_err(|err| {
                        ChimeraError::malformed(format!("WebAssembly memory parse failed: {err}"))
                    })?;
                    memory_count += 1;
                    if memory_count > MAX_MEMORIES {
                        return Err(ChimeraError::malformed(
                            "too many declared WebAssembly memories",
                        ));
                    }
                    has_memory = true;
                    memory_min_pages = Some(memory.initial);
                    memory_max_pages = memory.maximum;
                }
            }
            _ => {}
        }
    }

    let wasi_kind = if !core {
        if wasi_hint {
            "preview2-component"
        } else {
            "none"
        }
    } else if wasi_hint
        && imports.iter().any(|import| {
            WASI_P1_MODULES
                .iter()
                .any(|module| import.starts_with(module))
                || import.contains(".wasi_snapshot_preview1.")
        })
    {
        "preview1"
    } else if wasi_hint {
        "unknown"
    } else {
        "none"
    };
    if wasi_kind == "none" {
        warnings.push(
            "no WASI imports detected; only WASI modules have an external runtime route"
                .to_string(),
        );
    }
    warnings.push(DEPENDENCY_NOTE.to_string());

    let details = WasmDetails {
        container: if core {
            "wasm-core-module"
        } else {
            "wasm-component"
        }
        .to_string(),
        wasm_version: if core { 1 } else { 13 },
        wasi_kind: wasi_kind.to_string(),
        imports,
        exports,
        sections,
        has_memory,
        memory_min_pages,
        memory_max_pages,
    };

    Ok(TargetSpec {
        format: ExecutableFormat::Wasm,
        architectures: vec![Arch::Wasm32],
        abi: if core {
            "WebAssembly core module".to_string()
        } else {
            "WebAssembly component model".to_string()
        },
        kind: if core {
            BinaryKind::WasmCoreModule
        } else {
            BinaryKind::WasmComponent
        },
        bits: Some(32),
        endian: Some(Endianness::Little),
        target_os: None,
        interpreter: None,
        dependencies: None,
        graphics_apis: None,
        package_name: None,
        native_abis: None,
        platforms: Vec::new(),
        details: InspectionDetails {
            wasm: Some(details),
            ..InspectionDetails::default()
        },
        warnings,
    })
}

/// Bounded top-level section walker: returns section names, whether a
/// component's import/export payload mentions `wasi`, and whether the walk
/// consumed only the bounded header window of a larger file.
fn scan_sections(
    window: &[u8],
    core: bool,
    window_truncated: bool,
) -> Result<(Vec<String>, bool, bool)> {
    let _ = Bytes::new(window);
    let mut pos = 8usize;
    let mut sections: Vec<String> = Vec::new();
    let mut wasi_hint = false;
    while pos < window.len() {
        let id = window[pos];
        pos += 1;
        let length = leb_u32(window, &mut pos)? as usize;
        let name = section_name(id, core);
        sections.push(name.clone());
        if sections.len() > MAX_SECTIONS {
            return Err(ChimeraError::malformed(
                "WebAssembly section count exceeds bound",
            ));
        }
        if length > MAX_PAYLOAD_BYTES {
            return Err(ChimeraError::malformed(format!(
                "WebAssembly {name} section exceeds bounded payload size"
            )));
        }
        let end = pos.checked_add(length).ok_or_else(|| {
            ChimeraError::malformed("WebAssembly header read exceeds bounded window")
        })?;
        if end > window.len() {
            if !window_truncated && window.len() < 8 {
                return Err(ChimeraError::malformed("truncated WebAssembly header"));
            }
            return Err(ChimeraError::malformed(
                "WebAssembly header read exceeds bounded window",
            ));
        }
        if !core && (id == 10 || id == 11) {
            let payload = &window[pos..end];
            if contains_ascii_case_insensitive(payload, b"wasi") {
                wasi_hint = true;
            }
        }
        pos = end;
    }
    // Reaching the end of a truncated window means more sections may follow.
    Ok((sections, wasi_hint, window_truncated))
}

/// Bounded unsigned LEB128 (at most 5 bytes, mirroring Python's `_Reader`).
fn leb_u32(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    let mut value: u32 = 0;
    let mut shift = 0u32;
    for index in 0..5 {
        let byte = *bytes
            .get(*pos)
            .ok_or_else(|| ChimeraError::malformed("truncated WebAssembly header"))?;
        *pos += 1;
        value |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            if index == 4 && byte > 0x0f {
                return Err(ChimeraError::malformed("oversized u32 LEB128"));
            }
            return Ok(value);
        }
        shift += 7;
    }
    Err(ChimeraError::malformed("unterminated u32 LEB128"))
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}
