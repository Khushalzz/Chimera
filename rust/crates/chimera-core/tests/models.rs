use chimera_core::{
    rank_candidates, Arch, BinaryKind, ChimeraError, CompatibilityStatus, DescriptorCounts,
    DosDetails, Endianness, ErrorCode, ExecutableFormat, HostCapabilities, InspectionDetails,
    OperatingSystem, RuntimeCandidate, TargetSpec,
};

fn elf_spec() -> TargetSpec {
    TargetSpec {
        format: ExecutableFormat::Elf,
        architectures: vec![Arch::X86_64],
        abi: "GNU/Linux hint".to_string(),
        kind: BinaryKind::SharedObjectOrPie,
        bits: Some(64),
        endian: Some(Endianness::Little),
        target_os: Some(OperatingSystem::Linux),
        interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
        dependencies: Some(vec!["libc.so.6".to_string(), "libvulkan.so.1".to_string()]),
        graphics_apis: Some(vec!["Vulkan".to_string()]),
        package_name: None,
        native_abis: None,
        platforms: vec![],
        details: InspectionDetails {
            interpreter_status: Some("present".to_string()),
            dependency_source: Some("PT_DYNAMIC/DT_NEEDED".to_string()),
            ..InspectionDetails::default()
        },
        warnings: vec!["Direct dependency/graphics fingerprint only".to_string()],
    }
}

#[test]
fn target_spec_json_matches_python_contract() {
    let value = serde_json::to_value(elf_spec()).expect("serialize");
    assert_eq!(value["format"], "ELF");
    assert_eq!(value["architectures"][0], "x86_64");
    assert_eq!(value["abi"], "GNU/Linux hint");
    assert_eq!(value["kind"], "shared object or PIE");
    assert_eq!(value["bits"], 64);
    assert_eq!(value["endian"], "little");
    assert_eq!(value["target_os"], "linux");
    assert_eq!(value["interpreter"], "/lib64/ld-linux-x86-64.so.2");
    assert_eq!(value["dependencies"][1], "libvulkan.so.1");
    assert_eq!(value["graphics_apis"][0], "Vulkan");
    assert!(value["package_name"].is_null());
    assert!(value["native_abis"].is_null());
    assert_eq!(value["platforms"], serde_json::json!([]));
    assert_eq!(value["details"]["interpreter_status"], "present");
    assert_eq!(
        value["details"]["dependency_source"],
        "PT_DYNAMIC/DT_NEEDED"
    );
    // Only populated detail keys are serialized, matching the Python dict.
    assert!(value["details"].get("slices").is_none());
    assert_eq!(
        value["warnings"][0],
        "Direct dependency/graphics fingerprint only"
    );
}

#[test]
fn target_spec_json_roundtrip_for_every_format() {
    let specs = vec![
        elf_spec(),
        TargetSpec {
            format: ExecutableFormat::Pe,
            architectures: vec![Arch::X86],
            abi: "Windows console hint".to_string(),
            kind: BinaryKind::Dll,
            bits: Some(32),
            endian: Some(Endianness::Little),
            target_os: Some(OperatingSystem::Windows),
            interpreter: None,
            dependencies: Some(vec!["kernel32.dll".to_string()]),
            graphics_apis: None,
            package_name: None,
            native_abis: None,
            platforms: vec![],
            details: InspectionDetails {
                dependency_source: Some("goblin normal and delay-load DLL imports".to_string()),
                descriptor_counts: Some(DescriptorCounts {
                    import: 1,
                    delay_import: 0,
                }),
                ..InspectionDetails::default()
            },
            warnings: vec![],
        },
        TargetSpec {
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
            platforms: vec![],
            details: InspectionDetails {
                dos: Some(DosDetails {
                    header_paragraphs: 2,
                    pages: 1,
                    relocations: 0,
                    header_size: 32,
                    initial_cs: 0,
                    initial_ip: 0,
                    initial_ss: 0,
                    initial_sp: 0x100,
                    pe_header_offset: None,
                }),
                ..InspectionDetails::default()
            },
            warnings: vec![],
        },
        TargetSpec {
            format: ExecutableFormat::MachO,
            architectures: vec![Arch::Aarch64],
            abi: "Darwin family (OS unspecified)".to_string(),
            kind: BinaryKind::Bundle,
            bits: None,
            endian: None,
            target_os: Some(OperatingSystem::IosSimulator),
            interpreter: None,
            dependencies: Some(vec!["/usr/lib/libSystem.B.dylib".to_string()]),
            graphics_apis: None,
            package_name: None,
            native_abis: None,
            platforms: vec!["ios-simulator".to_string()],
            details: InspectionDetails::default(),
            warnings: vec![],
        },
    ];
    for spec in specs {
        let json = serde_json::to_string(&spec).expect("serialize");
        let back: TargetSpec = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(spec, back);
    }
}

#[test]
fn arch_and_kind_roundtrip() {
    for raw in [
        "x86",
        "x86_64",
        "aarch64",
        "mips64el",
        "ppc64le",
        "riscv64",
        "s390x",
        "loongarch64",
        "wasm32",
        "unknown-elf-999",
    ] {
        let arch = Arch::parse(raw);
        assert_eq!(arch.as_str(), raw);
        let json = serde_json::to_string(&arch).unwrap();
        assert_eq!(serde_json::from_str::<Arch>(&json).unwrap(), arch);
    }
    for raw in [
        "relocatable",
        "executable",
        "shared object or PIE",
        "core dump",
        "DLL",
        "object",
        "dylib",
        "bundle",
        "universal",
        "Mach file type 9",
        "archive",
        "core-module",
        "component",
        "MZ executable",
    ] {
        let kind = BinaryKind::parse(raw);
        assert_eq!(kind.as_string(), raw);
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(serde_json::from_str::<BinaryKind>(&json).unwrap(), kind);
    }
}

#[test]
fn operating_system_labels_match_python_strings() {
    for (os, raw) in [
        (OperatingSystem::Linux, "linux"),
        (OperatingSystem::Windows, "windows"),
        (OperatingSystem::Macos, "macos"),
        (OperatingSystem::IosSimulator, "ios-simulator"),
        (OperatingSystem::MacCatalyst, "mac-catalyst"),
        (OperatingSystem::WatchosSimulator, "watchos-simulator"),
        (OperatingSystem::VisionosSimulator, "visionos-simulator"),
        (OperatingSystem::Freebsd, "freebsd"),
        (OperatingSystem::Android, "android"),
        (OperatingSystem::Uefi, "uefi"),
        (OperatingSystem::Dos, "dos"),
    ] {
        assert_eq!(serde_json::to_string(&os).unwrap(), format!("\"{raw}\""));
        assert_eq!(OperatingSystem::parse(raw), Some(os));
    }
    assert_eq!(OperatingSystem::parse("plan9"), None);
}

#[test]
fn compatibility_status_labels_match_registry() {
    let labels: Vec<String> = CompatibilityStatus::ALL
        .iter()
        .map(|s| serde_json::to_string(s).unwrap())
        .collect();
    assert_eq!(
        labels,
        vec![
            "\"Verified\"",
            "\"Implemented but unverified\"",
            "\"Experimental\"",
            "\"Runtime unavailable\"",
            "\"Unsupported\""
        ]
    );
}

#[test]
fn error_serializes_code_and_detail() {
    let err = ChimeraError::malformed("invalid ELF identification").with_detail("elf");
    assert_eq!(err.code, ErrorCode::Malformed);
    assert_eq!(err.code.as_str(), "malformed");
    let value = serde_json::from_str::<serde_json::Value>(&err.to_json()).unwrap();
    assert_eq!(value["code"], "malformed");
    assert_eq!(value["message"], "invalid ELF identification");
    assert_eq!(value["detail"], "elf");
    assert_eq!(err.to_string(), "malformed: invalid ELF identification");
}

#[test]
fn planner_selects_first_eligible_candidate_and_never_grants_execution() {
    let host = HostCapabilities {
        os: "linux".to_string(),
        arch: Arch::X86_64,
        endianness: Endianness::Little,
        pointer_bits: 64,
        rust_core_version: "0.1.0".to_string(),
        inspection_engine: "chimera-rust-core".to_string(),
        native_translation: false,
    };
    let target = elf_spec();
    let candidates = vec![
        RuntimeCandidate {
            backend: "wine".to_string(),
            status: CompatibilityStatus::Verified,
            formats: vec![ExecutableFormat::Pe],
            architectures: vec![Arch::X86_64],
            host_os: None,
        },
        RuntimeCandidate {
            backend: "qemu-user".to_string(),
            status: CompatibilityStatus::Unsupported,
            formats: vec![ExecutableFormat::Elf],
            architectures: vec![Arch::X86_64],
            host_os: None,
        },
        RuntimeCandidate {
            backend: "macos-only".to_string(),
            status: CompatibilityStatus::Verified,
            formats: vec![ExecutableFormat::Elf],
            architectures: vec![Arch::X86_64],
            host_os: Some(OperatingSystem::Macos),
        },
        RuntimeCandidate {
            backend: "linux-native".to_string(),
            status: CompatibilityStatus::Verified,
            formats: vec![ExecutableFormat::Elf],
            architectures: vec![Arch::X86_64, Arch::Aarch64],
            host_os: None,
        },
    ];
    let plan = rank_candidates(&host, &target, &candidates);
    assert_eq!(plan.backend.as_deref(), Some("linux-native"));
    assert!(!plan.executes_guest);
    assert_eq!(plan.candidates.len(), 4);
    assert!(!plan.candidates[0].eligible);
    assert!(!plan.candidates[1].eligible);
    assert!(!plan.candidates[2].eligible);
    assert!(plan.candidates[3].eligible);

    let empty: Vec<RuntimeCandidate> = vec![];
    let plan = rank_candidates(&host, &target, &empty);
    assert_eq!(plan.backend, None);
    assert!(plan.reason.contains("no eligible runtime candidate"));
    assert!(!plan.executes_guest);
}
