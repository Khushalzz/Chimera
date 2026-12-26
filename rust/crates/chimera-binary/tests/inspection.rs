use chimera_binary::{inspect_bytes, inspect_path, Limits};
use chimera_core::{Arch, Endianness, ErrorCode, ExecutableFormat};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/", $name, ".bin")).as_slice()
    };
}

#[test]
fn identifies_supported_formats_and_architectures() {
    use Arch::*;
    use Endianness::{Big, Little};
    use ExecutableFormat::*;
    let cases = [
        (
            fixture!("elf64_x86_64_dynamic"),
            Elf,
            &[X86_64][..],
            Some(64),
            Some(Little),
        ),
        (
            fixture!("elf32_mips_big_endian"),
            Elf,
            &[Mips][..],
            Some(32),
            Some(Big),
        ),
        (
            fixture!("elf64_aarch64_little_endian"),
            Elf,
            &[Aarch64][..],
            Some(64),
            Some(Little),
        ),
        (
            fixture!("pe64_x64_console"),
            Pe,
            &[X86_64][..],
            Some(64),
            Some(Little),
        ),
        (
            fixture!("pe32_x86_console"),
            Pe,
            &[X86][..],
            Some(32),
            Some(Little),
        ),
        (
            fixture!("mach_thin"),
            MachO,
            &[Aarch64][..],
            Some(64),
            Some(Little),
        ),
        (
            fixture!("mach_fat"),
            MachO,
            &[Aarch64, X86_64][..],
            None,
            None,
        ),
        (
            fixture!("apk_container"),
            Apk,
            &[Aarch64, X86_64][..],
            None,
            None,
        ),
        (
            fixture!("dos_mz_executable"),
            Dos,
            &[X86][..],
            Some(16),
            Some(Little),
        ),
        (
            fixture!("wasm_wasi_preview1"),
            Wasm,
            &[Wasm32][..],
            Some(32),
            Some(Little),
        ),
        (
            fixture!("wasm_no_wasi"),
            Wasm,
            &[Wasm32][..],
            Some(32),
            Some(Little),
        ),
        (
            fixture!("wasm_component"),
            Wasm,
            &[Wasm32][..],
            Some(32),
            Some(Little),
        ),
    ];

    for (bytes, format, arches, bits, endian) in cases {
        let target = inspect_bytes(bytes, &Limits::default()).unwrap();
        assert_eq!(target.format, format);
        assert_eq!(target.architectures, arches, "{format:?}");
        assert_eq!(target.bits, bits, "{format:?}");
        assert_eq!(target.endian, endian, "{format:?}");
    }
}

#[test]
fn truncated_headers_are_rejected() {
    for bytes in [
        fixture!("elf64_x86_64_dynamic"),
        fixture!("pe64_x64_console"),
        fixture!("mach_thin"),
        fixture!("mach_fat"),
        fixture!("apk_container"),
        fixture!("dos_mz_executable"),
        fixture!("wasm_wasi_preview1"),
    ] {
        assert_eq!(
            inspect_bytes(&bytes[..5], &Limits::default())
                .unwrap_err()
                .code,
            ErrorCode::Malformed,
            "magic: {:?}",
            &bytes[..4]
        );
    }
}

#[test]
fn malformed_metadata_and_limits_have_structured_errors() {
    let default = Limits::default();
    let mut elf = fixture!("elf64_x86_64_dynamic").to_vec();
    elf[56..58].copy_from_slice(&4097u16.to_le_bytes());
    assert_eq!(
        inspect_bytes(&elf, &default).unwrap_err().code,
        ErrorCode::Malformed
    );
    let mut dos = fixture!("dos_mz_executable").to_vec();
    dos[8..10].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        inspect_bytes(&dos, &default).unwrap_err().code,
        ErrorCode::Malformed
    );
    assert_eq!(
        inspect_bytes(b"unknown", &default).unwrap_err().code,
        ErrorCode::UnrecognizedFormat
    );

    let blob = fixture!("elf32_mips_big_endian");
    let mut limits = Limits {
        max_input_bytes: blob.len(),
        ..default
    };
    inspect_bytes(blob, &limits).unwrap();
    limits.max_input_bytes -= 1;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/elf32_mips_big_endian.bin");
    for error in [
        inspect_bytes(blob, &limits).unwrap_err(),
        inspect_path(&path, &limits).unwrap_err(),
    ] {
        assert_eq!(error.code, ErrorCode::TooLarge);
        assert_eq!(error.detail.as_deref(), Some("max_input_bytes"));
    }
    assert_eq!(
        inspect_path(&path, &default).unwrap(),
        inspect_bytes(blob, &default).unwrap()
    );
    assert_eq!(
        inspect_path(path.parent().unwrap(), &default)
            .unwrap_err()
            .code,
        ErrorCode::NotRegularFile
    );
}

#[test]
fn malformed_format_specific_headers_are_rejected() {
    let mut pe = fixture!("pe64_x64_console").to_vec();
    let mut mach = fixture!("mach_thin").to_vec();
    let mut apk = fixture!("apk_container").to_vec();
    let mut wasm = fixture!("wasm_wasi_preview1").to_vec();

    let pe_offset = u32::from_le_bytes(pe[60..64].try_into().unwrap()) as usize;
    pe[pe_offset + 24..pe_offset + 26].fill(0);
    mach[16..20].copy_from_slice(&16_385u32.to_le_bytes());
    let directory_tail = apk.len() - 22;
    apk[directory_tail + 8..directory_tail + 12].copy_from_slice(&[1, 16, 1, 16]);
    wasm[4] = 2;

    for bytes in [pe, mach, apk, wasm] {
        let error = inspect_bytes(&bytes, &Limits::default()).unwrap_err();
        assert_eq!(error.code, ErrorCode::Malformed, "magic: {:?}", &bytes[..4]);
    }
}

#[test]
fn pe_import_scan_limit_preserves_base_metadata() {
    let bytes = fixture!("pe64_x64_console");
    let target = inspect_bytes(bytes, &Limits::default()).unwrap();
    assert_eq!(target.dependencies, Some(vec!["d3d11.dll".to_string()]));

    let limits = Limits {
        max_pe_import_scan: bytes.len() - 1,
        ..Limits::default()
    };
    let bounded = inspect_bytes(bytes, &limits).unwrap();
    assert_eq!(bounded.format, target.format);
    assert_eq!(bounded.architectures, target.architectures);
    assert_eq!(
        bounded.details.dependency_source.as_deref(),
        Some("unavailable")
    );
    assert_eq!(bounded.dependencies, None);
}

#[test]
fn dos_reports_page_count_and_entry_registers() {
    let mut bytes = fixture!("dos_mz_executable").to_vec();
    let target = inspect_bytes(&bytes, &Limits::default()).unwrap();
    let dos = target.details.dos.unwrap();
    assert_eq!((dos.pages, dos.initial_cs, dos.initial_ip), (1, 3, 0x12));
    assert_eq!(target.details.entry_point, Some(0x42));

    let header_size = 65_536;
    bytes.resize(header_size, 0);
    bytes[8..10].copy_from_slice(&((header_size / 16) as u16).to_le_bytes());
    let target = inspect_bytes(&bytes, &Limits::default()).unwrap();
    assert_eq!(target.details.dos.unwrap().header_size, header_size as u32);
}
