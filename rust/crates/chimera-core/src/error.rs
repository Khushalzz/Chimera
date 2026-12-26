//! The single structured error type shared by every Chimera Rust crate.
//!
//! Errors are data, not panics: every failure path in `chimera-core` and
//! `chimera-binary` returns `Result<T, ChimeraError>`. The Python bindings
//! translate this type into a `ValueError` subclass carrying `code` and
//! `detail`, so security-relevant rejections (size caps, malformed inputs)
//! stay machine-readable across the FFI boundary.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable machine-readable error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Underlying filesystem failure (other than not-found/permission).
    Io,
    /// The path does not exist.
    NotFound,
    /// The path exists but is not a regular file (directory, FIFO, device...).
    NotRegularFile,
    /// The operating system refused access to the path.
    PermissionDenied,
    /// The input exceeds the configured bound for this operation.
    TooLarge,
    /// The file magic does not match any format Chimera inspects.
    UnrecognizedFormat,
    /// The format was recognised but the structure is truncated or invalid.
    Malformed,
    /// The format is recognised but this variant/feature is not supported.
    Unsupported,
    /// A caller supplied an invalid argument (for example a non-UTF-8 path).
    InvalidArgument,
    /// An invariant inside the Rust core itself was violated.
    Internal,
}

impl ErrorCode {
    /// Stable snake_case identifier, identical to the JSON serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Io => "io",
            ErrorCode::NotFound => "not_found",
            ErrorCode::NotRegularFile => "not_regular_file",
            ErrorCode::PermissionDenied => "permission_denied",
            ErrorCode::TooLarge => "too_large",
            ErrorCode::UnrecognizedFormat => "unrecognized_format",
            ErrorCode::Malformed => "malformed",
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::Internal => "internal",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error returned by every fallible Rust-core API.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct ChimeraError {
    /// Stable classification.
    pub code: ErrorCode,
    /// Human-readable, bounded message (never contains file contents).
    pub message: String,
    /// Optional machine-readable context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ChimeraError {
    /// Construct an error with a code and message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    /// Attach machine-readable detail.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// The format was recognised but the structure is truncated or invalid.
    pub fn malformed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Malformed, message)
    }

    /// The magic does not match any inspected format.
    pub fn unrecognized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnrecognizedFormat, message)
    }

    /// The input exceeded a configured bound.
    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TooLarge, message)
    }

    /// Invalid caller argument.
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    /// Map an I/O error without leaking unbounded OS text.
    pub fn from_io(context: &str, error: &std::io::Error) -> Self {
        let code = match error.kind() {
            std::io::ErrorKind::NotFound => ErrorCode::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            _ => ErrorCode::Io,
        };
        Self::new(code, format!("{context}: {}", error.kind()))
    }

    /// JSON representation compatible with the Python bindings.
    pub fn to_json(&self) -> String {
        // Serializing a struct of strings and a unit enum cannot fail.
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                "{{\"code\":\"{}\",\"message\":\"internal serialization failure\"}}",
                self.code.as_str()
            )
        })
    }
}

impl From<std::io::Error> for ChimeraError {
    fn from(error: std::io::Error) -> Self {
        ChimeraError::from_io("io error", &error)
    }
}

/// Convenience result alias used across the Rust core.
pub type Result<T> = std::result::Result<T, ChimeraError>;
