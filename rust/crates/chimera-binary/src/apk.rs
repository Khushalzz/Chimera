//! Android APK metadata from the ZIP central directory only (no extraction,
//! no decompression, no ZIP64/multidisk support).
//!
//! Validation mirrors `chimera.metadata._apk`. Native ABIs are inferred from
//! `lib/<abi>/*.so` filenames only. Android binary XML manifests are not
//! decoded by the Rust core, so `package_name` stays `None` and a warning is
//! recorded; the Python optional `pyaxmlparser` path remains available.

use crate::limits::{MAX_ZIP_DIRECTORY, MAX_ZIP_ENTRIES};
use chimera_core::{
    Arch, BinaryKind, ChimeraError, ExecutableFormat, InspectionDetails, OperatingSystem, Result,
    TargetSpec,
};

use crate::elf::DEPENDENCY_NOTE;

/// Map an ABI directory name to the architecture identifier.
fn apk_arch(directory: &str) -> Option<Arch> {
    Some(match directory {
        "armeabi" | "armeabi-v7a" => Arch::Arm,
        "arm64-v8a" => Arch::Aarch64,
        "x86" => Arch::X86,
        "x86_64" => Arch::X86_64,
        "riscv64" => Arch::Riscv64,
        _ => return None,
    })
}

fn le16(bytes: &[u8], offset: usize) -> Result<u16> {
    let raw = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| ChimeraError::malformed("invalid ZIP directory"))?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn le32(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| ChimeraError::malformed("invalid ZIP directory"))?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Decode a ZIP entry name: UTF-8 when flag 0x800 is set, otherwise ASCII
/// with non-ASCII bytes replaced (APK entries are conventionally ASCII; the
/// Python path uses CP437).
fn decode_name(raw: &[u8], utf8: bool) -> Result<String> {
    if utf8 {
        return std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| ChimeraError::malformed("invalid ZIP name"));
    }
    if raw.iter().any(|byte| *byte >= 0x80) {
        return Err(ChimeraError::malformed(
            "non-ASCII CP437 ZIP entry names are not supported by the Rust inspector",
        ));
    }
    Ok(String::from_utf8_lossy(raw).into_owned())
}

/// Inspect an APK. `bytes` must already start with `PK\x03\x04`.
pub fn inspect(bytes: &[u8]) -> Result<TargetSpec> {
    let size = bytes.len();
    let tailoff = size.saturating_sub(65_535 + 22);
    let tail = &bytes[tailoff..];
    let marker = rfind(tail, b"PK\x05\x06")
        .ok_or_else(|| ChimeraError::malformed("missing ZIP central directory"))?;
    if tail.len() - marker < 22 {
        return Err(ChimeraError::malformed("missing ZIP central directory"));
    }
    let disk = le16(tail, marker + 4)?;
    let cdisk = le16(tail, marker + 6)?;
    let disk_entries = le16(tail, marker + 8)?;
    let entries = le16(tail, marker + 10)? as usize;
    let cdsize = le32(tail, marker + 12)? as usize;
    let cdoff = le32(tail, marker + 16)? as usize;
    let comment = le16(tail, marker + 20)? as usize;
    if marker + 22 + comment != tail.len()
        || disk != 0
        || cdisk != 0
        || disk_entries != entries as u16
        || !(1..=MAX_ZIP_ENTRIES).contains(&entries)
    {
        return Err(ChimeraError::malformed("invalid ZIP directory"));
    }
    if cdsize > MAX_ZIP_DIRECTORY || cdoff + cdsize != tailoff + marker {
        return Err(ChimeraError::malformed("invalid/oversized ZIP directory"));
    }
    let directory = bytes
        .get(cdoff..cdoff + cdsize)
        .ok_or_else(|| ChimeraError::malformed("invalid ZIP directory"))?;

    let mut pos = 0usize;
    let mut manifests = 0usize;
    let mut abis: Vec<String> = Vec::new();
    let mut libs: Vec<String> = Vec::new();
    let mut dex: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();

    for _ in 0..entries {
        if directory.len() - pos < 46 || &directory[pos..pos + 4] != b"PK\x01\x02" {
            return Err(ChimeraError::malformed("invalid ZIP directory entry"));
        }
        let flags = le16(directory, pos + 8)?;
        let method = le16(directory, pos + 10)?;
        let compressed = le32(directory, pos + 20)?;
        let uncompressed = le32(directory, pos + 24)?;
        let namelen = le16(directory, pos + 28)? as usize;
        let extralen = le16(directory, pos + 30)? as usize;
        let commentlen = le16(directory, pos + 32)? as usize;
        let diskno = le16(directory, pos + 34)?;
        let localoff = le32(directory, pos + 42)? as usize;
        let stop = pos + 46 + namelen + extralen + commentlen;
        if !(1..=4_096).contains(&namelen) || stop > directory.len() || diskno != 0 {
            return Err(ChimeraError::malformed("invalid ZIP entry"));
        }
        if compressed == 0xffff_ffff || uncompressed == 0xffff_ffff || localoff == 0xffff_ffff {
            return Err(ChimeraError::malformed("invalid ZIP entry"));
        }
        if localoff + 30 > cdoff {
            return Err(ChimeraError::malformed("invalid ZIP entry"));
        }
        let rawname = &directory[pos + 46..pos + 46 + namelen];
        let name = decode_name(rawname, flags & 0x0800 != 0)?;
        if name.contains('\0') || seen.contains(&name) {
            return Err(ChimeraError::malformed("ambiguous ZIP filename"));
        }
        seen.push(name.clone());

        let local = bytes
            .get(localoff..localoff + 30)
            .ok_or_else(|| ChimeraError::malformed("invalid ZIP local header"))?;
        if &local[0..4] != b"PK\x03\x04"
            || le16(local, 6)? != flags
            || le16(local, 8)? != method
        {
            return Err(ChimeraError::malformed("invalid ZIP local header"));
        }
        let localnamelen = le16(local, 26)? as usize;
        let localextra = le16(local, 28)? as usize;
        let datapos = localoff + 30 + localnamelen + localextra;
        if localnamelen != namelen || datapos + compressed as usize > cdoff {
            return Err(ChimeraError::malformed(
                "ZIP local header mismatch or invalid data extent",
            ));
        }
        if bytes.get(localoff + 30..localoff + 30 + localnamelen) != Some(rawname) {
            return Err(ChimeraError::malformed(
                "ZIP local header mismatch or invalid data extent",
            ));
        }
        ranges.push((localoff, datapos + compressed as usize));

        if name == "AndroidManifest.xml" {
            if flags & 1 != 0 || uncompressed == 0 {
                return Err(ChimeraError::malformed("empty/encrypted manifest"));
            }
            manifests += 1;
        }
        let components: Vec<&str> = name.split('/').collect();
        if components.len() == 3
            && components[0] == "lib"
            && components[2].ends_with(".so")
            && apk_arch(components[1]).is_some()
        {
            let abi = components[1].to_string();
            if !abis.contains(&abi) {
                abis.push(abi);
            }
        }
        if components.len() == 3 && components[0] == "lib" && components[2].ends_with(".so") {
            libs.push(name.clone());
        }
        if is_dex_filename(&name) {
            dex.push(name.clone());
        }
        pos = stop;
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(ChimeraError::malformed("overlapping ZIP records"));
    }
    if pos != directory.len() || manifests != 1 {
        return Err(ChimeraError::malformed(
            "not an Android APK metadata layout",
        ));
    }

    libs.sort();
    dex.sort();
    abis.sort();
    let known: Vec<String> = abis
        .iter()
        .filter(|abi| apk_arch(abi).is_some())
        .cloned()
        .collect();
    let mut architectures: Vec<Arch> = Vec::new();
    for abi in &abis {
        if let Some(arch) = apk_arch(abi) {
            if !architectures.contains(&arch) {
                architectures.push(arch);
            }
        }
    }
    architectures.sort_by(|a, b| a.as_str().cmp(b.as_str()));

    let mut warnings: Vec<String> = Vec::new();
    if abis.is_empty() {
        warnings.push(
            "No conventional lib/<ABI>/*.so entries; this does not prove universal ABI compatibility"
                .to_string(),
        );
    }
    if abis.iter().any(|abi| apk_arch(abi).is_none()) {
        warnings.push("APK has unrecognized native ABI directory names".to_string());
    }
    warnings.push(
        "APK manifest/package not decoded: the Rust core does not decode Android binary XML"
            .to_string(),
    );
    warnings.push(DEPENDENCY_NOTE.to_string());

    Ok(TargetSpec {
        format: ExecutableFormat::Apk,
        architectures,
        abi: "Android (native ABI inferred from filenames only)".to_string(),
        kind: BinaryKind::Archive,
        bits: None,
        endian: None,
        target_os: Some(OperatingSystem::Android),
        interpreter: None,
        dependencies: None,
        graphics_apis: None,
        package_name: None,
        native_abis: Some(abis),
        platforms: Vec::new(),
        details: InspectionDetails {
            native_libraries_from_filenames: Some(libs),
            dex_filenames: Some(dex),
            known_native_abis: Some(known),
            package_source: Some("unknown".to_string()),
            ..InspectionDetails::default()
        },
        warnings,
    })
}

fn is_dex_filename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("classes") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".dex") else {
        return false;
    };
    rest.is_empty() || rest.bytes().all(|byte| byte.is_ascii_digit())
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .rev()
        .find(|&index| &haystack[index..index + needle.len()] == needle)
}
