//! Typed, serialisable models shared by the inspector, the Python bindings and
//! the future Rust planner.
//!
//! JSON field names and string values intentionally match the public
//! `chimera.metadata` / `chimera.artifact_inspection.TargetSpec` contract so
//! the Rust inspector can be a drop-in backend for the Python inspector.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// CPU architecture identifiers, exactly as emitted by `chimera.metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Arch {
    X86,
    X86_64,
    Arm,
    Aarch64,
    Riscv32,
    Riscv64,
    Mips,
    Mipsel,
    Mips64,
    Mips64el,
    Ppc,
    Ppc64,
    Ppc64le,
    S390x,
    Loongarch64,
    Wasm32,
    /// Forward-compatible identifier such as `unknown-elf-999`.
    Unknown(String),
}

impl Arch {
    /// Parse the canonical identifier; unknown but well-formed identifiers are
    /// preserved in `Arch::Unknown`.
    pub fn parse(value: &str) -> Self {
        match value {
            "x86" => Arch::X86,
            "x86_64" => Arch::X86_64,
            "arm" => Arch::Arm,
            "aarch64" => Arch::Aarch64,
            "riscv32" => Arch::Riscv32,
            "riscv64" => Arch::Riscv64,
            "mips" => Arch::Mips,
            "mipsel" => Arch::Mipsel,
            "mips64" => Arch::Mips64,
            "mips64el" => Arch::Mips64el,
            "ppc" => Arch::Ppc,
            "ppc64" => Arch::Ppc64,
            "ppc64le" => Arch::Ppc64le,
            "s390x" => Arch::S390x,
            "loongarch64" => Arch::Loongarch64,
            "wasm32" => Arch::Wasm32,
            other => Arch::Unknown(other.to_string()),
        }
    }

    /// Canonical identifier string.
    pub fn as_str(&self) -> &str {
        match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86_64",
            Arch::Arm => "arm",
            Arch::Aarch64 => "aarch64",
            Arch::Riscv32 => "riscv32",
            Arch::Riscv64 => "riscv64",
            Arch::Mips => "mips",
            Arch::Mipsel => "mipsel",
            Arch::Mips64 => "mips64",
            Arch::Mips64el => "mips64el",
            Arch::Ppc => "ppc",
            Arch::Ppc64 => "ppc64",
            Arch::Ppc64le => "ppc64le",
            Arch::S390x => "s390x",
            Arch::Loongarch64 => "loongarch64",
            Arch::Wasm32 => "wasm32",
            Arch::Unknown(other) => other,
        }
    }

    /// Native architecture of the machine running this code.
    pub fn host() -> Self {
        let raw = match std::env::consts::ARCH {
            "x86" => "x86",
            "x86_64" => "x86_64",
            "arm" => "arm",
            "aarch64" => "aarch64",
            "riscv32" => "riscv32",
            "riscv64" => "riscv64",
            "s390x" => "s390x",
            other => return Arch::Unknown(format!("unknown-{other}")),
        };
        Arch::parse(raw)
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Arch {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Arch::parse(s))
    }
}

impl Serialize for Arch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Arch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Arch::parse(&raw))
    }
}

/// Host / guest operating-system hints. Serialized names match the Python
/// inspector strings (`mac-catalyst`, `ios-simulator`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OperatingSystem {
    #[serde(rename = "linux")]
    Linux,
    #[serde(rename = "windows")]
    Windows,
    #[serde(rename = "macos")]
    Macos,
    #[serde(rename = "ios")]
    Ios,
    #[serde(rename = "tvos")]
    Tvos,
    #[serde(rename = "watchos")]
    Watchos,
    #[serde(rename = "bridgeos")]
    Bridgeos,
    #[serde(rename = "mac-catalyst")]
    MacCatalyst,
    #[serde(rename = "ios-simulator")]
    IosSimulator,
    #[serde(rename = "tvos-simulator")]
    TvosSimulator,
    #[serde(rename = "watchos-simulator")]
    WatchosSimulator,
    #[serde(rename = "driverkit")]
    Driverkit,
    #[serde(rename = "visionos")]
    Visionos,
    #[serde(rename = "visionos-simulator")]
    VisionosSimulator,
    #[serde(rename = "freebsd")]
    Freebsd,
    #[serde(rename = "android")]
    Android,
    #[serde(rename = "uefi")]
    Uefi,
    #[serde(rename = "dos")]
    Dos,
}

impl OperatingSystem {
    /// Canonical identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            OperatingSystem::Linux => "linux",
            OperatingSystem::Windows => "windows",
            OperatingSystem::Macos => "macos",
            OperatingSystem::Ios => "ios",
            OperatingSystem::Tvos => "tvos",
            OperatingSystem::Watchos => "watchos",
            OperatingSystem::Bridgeos => "bridgeos",
            OperatingSystem::MacCatalyst => "mac-catalyst",
            OperatingSystem::IosSimulator => "ios-simulator",
            OperatingSystem::TvosSimulator => "tvos-simulator",
            OperatingSystem::WatchosSimulator => "watchos-simulator",
            OperatingSystem::Driverkit => "driverkit",
            OperatingSystem::Visionos => "visionos",
            OperatingSystem::VisionosSimulator => "visionos-simulator",
            OperatingSystem::Freebsd => "freebsd",
            OperatingSystem::Android => "android",
            OperatingSystem::Uefi => "uefi",
            OperatingSystem::Dos => "dos",
        }
    }

    /// Parse a canonical identifier, or `None` when it is not one of the
    /// known operating systems.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "linux" => OperatingSystem::Linux,
            "windows" => OperatingSystem::Windows,
            "macos" => OperatingSystem::Macos,
            "ios" => OperatingSystem::Ios,
            "tvos" => OperatingSystem::Tvos,
            "watchos" => OperatingSystem::Watchos,
            "bridgeos" => OperatingSystem::Bridgeos,
            "mac-catalyst" => OperatingSystem::MacCatalyst,
            "ios-simulator" => OperatingSystem::IosSimulator,
            "tvos-simulator" => OperatingSystem::TvosSimulator,
            "watchos-simulator" => OperatingSystem::WatchosSimulator,
            "driverkit" => OperatingSystem::Driverkit,
            "visionos" => OperatingSystem::Visionos,
            "visionos-simulator" => OperatingSystem::VisionosSimulator,
            "freebsd" => OperatingSystem::Freebsd,
            "android" => OperatingSystem::Android,
            "uefi" => OperatingSystem::Uefi,
            "dos" => OperatingSystem::Dos,
            _ => return None,
        })
    }
}

impl fmt::Display for OperatingSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Container format (independent of compatibility: ELF does not imply Linux).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExecutableFormat {
    #[serde(rename = "ELF")]
    Elf,
    #[serde(rename = "PE")]
    Pe,
    #[serde(rename = "Mach-O")]
    MachO,
    #[serde(rename = "WASM")]
    Wasm,
    #[serde(rename = "DOS")]
    Dos,
    #[serde(rename = "APK")]
    Apk,
}

impl ExecutableFormat {
    /// Canonical identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            ExecutableFormat::Elf => "ELF",
            ExecutableFormat::Pe => "PE",
            ExecutableFormat::MachO => "Mach-O",
            ExecutableFormat::Wasm => "WASM",
            ExecutableFormat::Dos => "DOS",
            ExecutableFormat::Apk => "APK",
        }
    }

    /// Parse a canonical identifier.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "ELF" => ExecutableFormat::Elf,
            "PE" => ExecutableFormat::Pe,
            "Mach-O" => ExecutableFormat::MachO,
            "WASM" => ExecutableFormat::Wasm,
            "DOS" => ExecutableFormat::Dos,
            "APK" => ExecutableFormat::Apk,
            _ => return None,
        })
    }
}

/// Byte order of the guest image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Endianness {
    Little,
    Big,
}

impl Endianness {
    /// Canonical identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Endianness::Little => "little",
            Endianness::Big => "big",
        }
    }
}

/// Executable kind using the exact human-readable strings of the Python
/// inspector (`shared object or PIE`, `DLL`, `universal`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BinaryKind {
    Relocatable,
    Executable,
    SharedObjectOrPie,
    CoreDump,
    Dll,
    MachObject,
    Dylib,
    Bundle,
    MachUniversal,
    /// Any other Mach-O file type, rendered as `Mach file type {n}`.
    MachFileType(u32),
    Archive,
    WasmCoreModule,
    WasmComponent,
    DosMzExecutable,
    Other(String),
}

impl BinaryKind {
    /// Parse one of the canonical kind strings.
    pub fn parse(value: &str) -> Self {
        match value {
            "relocatable" => BinaryKind::Relocatable,
            "executable" => BinaryKind::Executable,
            "shared object or PIE" => BinaryKind::SharedObjectOrPie,
            "core dump" => BinaryKind::CoreDump,
            "DLL" => BinaryKind::Dll,
            "object" => BinaryKind::MachObject,
            "dylib" => BinaryKind::Dylib,
            "bundle" => BinaryKind::Bundle,
            "universal" => BinaryKind::MachUniversal,
            "archive" => BinaryKind::Archive,
            "core-module" => BinaryKind::WasmCoreModule,
            "component" => BinaryKind::WasmComponent,
            "MZ executable" => BinaryKind::DosMzExecutable,
            other => {
                if let Some(rest) = other.strip_prefix("Mach file type ") {
                    if let Ok(number) = rest.parse::<u32>() {
                        return BinaryKind::MachFileType(number);
                    }
                }
                BinaryKind::Other(other.to_string())
            }
        }
    }

    /// Canonical string, matching `chimera.artifact_inspection.TargetSpec.kind`.
    pub fn as_string(&self) -> String {
        match self {
            BinaryKind::Relocatable => "relocatable".to_string(),
            BinaryKind::Executable => "executable".to_string(),
            BinaryKind::SharedObjectOrPie => "shared object or PIE".to_string(),
            BinaryKind::CoreDump => "core dump".to_string(),
            BinaryKind::Dll => "DLL".to_string(),
            BinaryKind::MachObject => "object".to_string(),
            BinaryKind::Dylib => "dylib".to_string(),
            BinaryKind::Bundle => "bundle".to_string(),
            BinaryKind::MachUniversal => "universal".to_string(),
            BinaryKind::MachFileType(number) => format!("Mach file type {number}"),
            BinaryKind::Archive => "archive".to_string(),
            BinaryKind::WasmCoreModule => "core-module".to_string(),
            BinaryKind::WasmComponent => "component".to_string(),
            BinaryKind::DosMzExecutable => "MZ executable".to_string(),
            BinaryKind::Other(text) => text.clone(),
        }
    }
}

impl fmt::Display for BinaryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_string())
    }
}

impl Serialize for BinaryKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_string())
    }
}

impl<'de> Deserialize<'de> for BinaryKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(BinaryKind::parse(&raw))
    }
}

/// Counts of parsed PE import descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DescriptorCounts {
    #[serde(rename = "DIRECTORY_ENTRY_IMPORT")]
    pub import: usize,
    #[serde(rename = "DIRECTORY_ENTRY_DELAY_IMPORT")]
    pub delay_import: usize,
}

/// One architecture slice of a Mach-O file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachSlice {
    pub arch: Arch,
    pub platforms: Vec<String>,
    #[serde(default)]
    pub minimum_os: Option<String>,
    #[serde(default)]
    pub interpreter: Option<String>,
    pub dependencies: Vec<String>,
}

/// Header facts for a DOS MZ executable that has no PE header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DosDetails {
    pub header_paragraphs: u16,
    pub pages: u16,
    pub relocations: u16,
    pub header_size: u16,
    pub initial_cs: u16,
    pub initial_ip: u16,
    pub initial_ss: u16,
    pub initial_sp: u16,
    #[serde(default)]
    pub pe_header_offset: Option<u32>,
}

/// WebAssembly container summary (core module or component).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmDetails {
    pub container: String,
    pub wasm_version: u32,
    pub wasi_kind: String,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub sections: Vec<String>,
    pub has_memory: bool,
    #[serde(default)]
    pub memory_min_pages: Option<u64>,
    #[serde(default)]
    pub memory_max_pages: Option<u64>,
}

/// Format-specific supplemental facts. Only fields relevant to the inspected
/// format are serialized, mirroring the Python `details` dictionary.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InspectionDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_counts: Option<DescriptorCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slices: Option<Vec<MachSlice>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_libraries_from_filenames: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dex_filenames: Option<Vec<String>>,
    /// ABI directory names recognised from `lib/<directory>/*.so` (for
    /// example `arm64-v8a`), mirroring the Python `details` dictionary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_native_abis: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_source: Option<String>,
    /// Entry point where meaningful: ELF virtual address, PE RVA,
    /// Mach-O entry offset (thin only), DOS real-mode `CS:IP` linear address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm: Option<WasmDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dos: Option<DosDetails>,
}

/// The single inspection result shared by Rust callers and Python.
///
/// This is the JSON-compatible counterpart of
/// `chimera.artifact_inspection.TargetSpec` (all dataclass fields are present
/// with the same names and value types).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSpec {
    pub format: ExecutableFormat,
    pub architectures: Vec<Arch>,
    pub abi: String,
    pub kind: BinaryKind,
    #[serde(default)]
    pub bits: Option<u16>,
    #[serde(default)]
    pub endian: Option<Endianness>,
    #[serde(default)]
    pub target_os: Option<OperatingSystem>,
    #[serde(default)]
    pub interpreter: Option<String>,
    #[serde(default)]
    pub dependencies: Option<Vec<String>>,
    #[serde(default)]
    pub graphics_apis: Option<Vec<String>>,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub native_abis: Option<Vec<String>>,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub details: InspectionDetails,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Capabilities of the host machine, as seen by the Rust core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub os: String,
    pub arch: Arch,
    pub endianness: Endianness,
    pub pointer_bits: u16,
    pub rust_core_version: String,
    pub inspection_engine: String,
    /// Always `false` in Phase 3: the native translator is not implemented.
    pub native_translation: bool,
}

impl HostCapabilities {
    /// Probe the compiling host using `std::env::consts` only.
    pub fn current(core_version: &str, engine: &str) -> Self {
        let pointer_bits = if cfg!(target_pointer_width = "64") {
            64
        } else {
            32
        };
        Self {
            os: std::env::consts::OS.to_string(),
            arch: Arch::host(),
            endianness: if cfg!(target_endian = "little") {
                Endianness::Little
            } else {
                Endianness::Big
            },
            pointer_bits,
            rust_core_version: core_version.to_string(),
            inspection_engine: engine.to_string(),
            native_translation: false,
        }
    }
}

/// The five compatibility labels used by `chimera.mesh_registry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompatibilityStatus {
    #[serde(rename = "Verified")]
    Verified,
    #[serde(rename = "Implemented but unverified")]
    ImplementedUnverified,
    #[serde(rename = "Experimental")]
    Experimental,
    #[serde(rename = "Runtime unavailable")]
    RuntimeUnavailable,
    #[serde(rename = "Unsupported")]
    Unsupported,
}

impl CompatibilityStatus {
    /// All labels in registry order.
    pub const ALL: [CompatibilityStatus; 5] = [
        CompatibilityStatus::Verified,
        CompatibilityStatus::ImplementedUnverified,
        CompatibilityStatus::Experimental,
        CompatibilityStatus::RuntimeUnavailable,
        CompatibilityStatus::Unsupported,
    ];
}

/// A runtime candidate proposed for a target (used by the Rust planner model;
/// the Python router remains the authority for dispatch in Phase 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCandidate {
    pub backend: String,
    pub status: CompatibilityStatus,
    pub formats: Vec<ExecutableFormat>,
    pub architectures: Vec<Arch>,
    #[serde(default)]
    pub host_os: Option<OperatingSystem>,
}

/// The planner's assessment of one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateAssessment {
    pub backend: String,
    pub status: CompatibilityStatus,
    pub eligible: bool,
    pub reason: String,
}

/// Typed execution plan. `backend == None` means no candidate was eligible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPlan {
    pub format: ExecutableFormat,
    pub target_os: Option<OperatingSystem>,
    pub architectures: Vec<Arch>,
    pub host_os: String,
    pub host_arch: Arch,
    pub backend: Option<String>,
    pub reason: String,
    pub candidates: Vec<CandidateAssessment>,
    /// Always `false` in Phase 3: planning never grants execution trust.
    pub executes_guest: bool,
}
