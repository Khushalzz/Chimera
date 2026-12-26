//! Input bounds. Every bound is enforced before or during parsing; exceeding
//! one is a structured `TooLarge` or `Malformed` error, never a panic.

use chimera_core::{ChimeraError, Result};

/// Maximum number of bytes `inspect_bytes` accepts. Larger inputs are rejected
/// with `ErrorCode::TooLarge` before any parser runs. Matches the Python
/// WebAssembly digest bound (512 MiB) and is far above realistic executables.
pub const MAX_INPUT_BYTES: usize = 512 * 1024 * 1024;

/// Maximum number of program/segment/section entries any parser will walk.
pub const MAX_TABLE_ENTRIES: usize = 16_384;

/// Maximum bytes of a single metadata string (interpreter, dylib name, ...).
pub const MAX_METADATA_STRING: usize = 4_096;

/// Maximum number of dependency names reported for one target.
pub const MAX_DEPENDENCIES: usize = 4_096;

/// Maximum PE import scan size (mirrors the Python 256 MiB bound).
pub const MAX_PE_IMPORT_SCAN: usize = 256 * 1024 * 1024;

/// Maximum Mach-O load commands accepted.
pub const MAX_MACH_LOAD_COMMANDS: usize = 16_384;

/// Maximum ZIP central-directory size for APK metadata (mirrors Python).
pub const MAX_ZIP_DIRECTORY: usize = 4 * 1024 * 1024;
pub const MAX_ZIP_ENTRIES: usize = 4_096;

/// Caller-tunable inspection limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Upper bound on the total input size in bytes.
    pub max_input_bytes: usize,
    /// Upper bound on PE import-table scanning (bytes).
    pub max_pe_import_scan: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_pe_import_scan: MAX_PE_IMPORT_SCAN,
        }
    }
}

impl Limits {
    /// Reject an input larger than the configured bound.
    pub fn check_len(&self, len: usize) -> Result<()> {
        if len > self.max_input_bytes {
            return Err(ChimeraError::too_large(format!(
                "input is {len} bytes, exceeding the {}-byte inspection limit",
                self.max_input_bytes
            ))
            .with_detail("max_input_bytes"));
        }
        Ok(())
    }
}

/// Bounds-checked little/big-endian readers used by the header validators.
/// They return `Malformed` instead of panicking on truncated data.
#[derive(Debug, Clone, Copy)]
pub struct Bytes<'a> {
    data: &'a [u8],
}

impl<'a> Bytes<'a> {
    /// Wrap a byte slice.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Raw slice access after a bounds check.
    pub fn range(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        offset
            .checked_add(len)
            .and_then(|end| self.data.get(offset..end))
            .ok_or_else(|| ChimeraError::malformed("metadata range outside file"))
    }

    /// Read `N` bytes at `offset`.
    pub fn array<const N: usize>(&self, offset: usize) -> Result<[u8; N]> {
        let slice = self.range(offset, N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Unsigned 16-bit integer with explicit byte order.
    pub fn u16(&self, offset: usize, little: bool) -> Result<u16> {
        let raw = self.array::<2>(offset)?;
        Ok(if little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    }

    /// Unsigned 32-bit integer with explicit byte order.
    pub fn u32(&self, offset: usize, little: bool) -> Result<u32> {
        let raw = self.array::<4>(offset)?;
        Ok(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }

    /// Unsigned 64-bit integer with explicit byte order.
    pub fn u64(&self, offset: usize, little: bool) -> Result<u64> {
        let raw = self.array::<8>(offset)?;
        Ok(if little {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        })
    }

}

/// Decode bytes as UTF-8, replacing invalid sequences (Python uses
/// `errors="backslashreplace"`; both are lossy only for malformed metadata).
pub fn decode_lossy(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(text) => text.to_string(),
        Err(_) => String::from_utf8_lossy(raw).into_owned(),
    }
}
