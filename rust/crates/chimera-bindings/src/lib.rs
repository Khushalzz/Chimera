//! Optional PyO3 extension exposing the Chimera Rust core to Python.
//!
//! Every function returns a JSON **envelope** so structured errors cross the
//! FFI boundary without relying on Python exception attributes:
//!
//! ```text
//! {"ok": true,  "value": <TargetSpec | plan | capabilities>}
//! {"ok": false, "error": {"code": "...", "message": "...", "detail": "..."}}
//! ```
//!
//! The Python wrapper `chimera/rust_core.py` decodes the envelope and raises
//! `chimera.metadata.MetadataError` for errors, so a Rust rejection is never
//! silently converted into a fallback.
//!
//! This module contains no `unsafe` code.

#![forbid(unsafe_code)]

use chimera_binary::{inspect_bytes, inspect_path, Limits, MAX_INPUT_BYTES};
use chimera_core::{
    rank_candidates, ChimeraError, CompatibilityStatus, ErrorCode, HostCapabilities,
    RuntimeCandidate, TargetSpec, CORE_VERSION, ENGINE_NAME,
};
use pyo3::prelude::*;
use pyo3::types::PyModule;
use std::path::Path;

fn ok_envelope(value_json: String) -> String {
    format!("{{\"ok\":true,\"value\":{value_json}}}")
}

fn err_envelope(error: &ChimeraError) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", error.to_json())
}

fn run<T: serde::Serialize>(result: chimera_core::Result<T>) -> String {
    match result {
        Ok(value) => match serde_json::to_string(&value) {
            Ok(json) => ok_envelope(json),
            Err(err) => err_envelope(&ChimeraError::new(
                ErrorCode::Internal,
                format!("serialization failed: {err}"),
            )),
        },
        Err(err) => err_envelope(&err),
    }
}

fn limits_from(max_input_bytes: Option<usize>) -> chimera_core::Result<Limits> {
    let mut limits = Limits::default();
    if let Some(value) = max_input_bytes {
        if value == 0 || value > MAX_INPUT_BYTES {
            return Err(ChimeraError::invalid_argument(format!(
                "max_input_bytes must be between 1 and {MAX_INPUT_BYTES}"
            )));
        }
        limits.max_input_bytes = value;
    }
    Ok(limits)
}

/// Inspect a file on disk. `path` must be valid UTF-8 (Python passes `str`).
#[pyfunction]
#[pyo3(signature = (path, max_input_bytes = None))]
fn inspect_path_json(path: String, max_input_bytes: Option<usize>) -> String {
    let result = limits_from(max_input_bytes).and_then(|limits| {
        inspect_path(Path::new(&path), &limits)
    });
    run(result)
}

/// Inspect an in-memory byte string without touching the filesystem.
#[pyfunction]
#[pyo3(signature = (data, max_input_bytes = None))]
fn inspect_bytes_json(data: &[u8], max_input_bytes: Option<usize>) -> String {
    let result = limits_from(max_input_bytes)
        .and_then(|limits| inspect_bytes(data, &limits));
    run(result)
}

/// Core version and engine identity. `native_translation` is always false.
#[pyfunction]
fn core_info_json() -> String {
    let info = CoreInfo {
        engine: ENGINE_NAME,
        version: CORE_VERSION,
        max_input_bytes: MAX_INPUT_BYTES,
        native_translation: false,
    };
    run(Ok(info))
}

#[derive(serde::Serialize)]
struct CoreInfo {
    engine: &'static str,
    version: &'static str,
    max_input_bytes: usize,
    native_translation: bool,
}

/// Host capabilities as seen by the compiled Rust core.
#[pyfunction]
fn host_capabilities_json() -> String {
    let host = HostCapabilities::current(CORE_VERSION, ENGINE_NAME);
    run(Ok(host))
}

/// The five compatibility labels used by `chimera.mesh_registry`.
#[pyfunction]
fn compatibility_statuses_json() -> String {
    let labels: Vec<CompatibilityStatus> = CompatibilityStatus::ALL.to_vec();
    run(Ok(labels))
}

/// Pure candidate ranking over typed models. Never launches anything.
#[pyfunction]
fn rank_candidates_json(
    host_json: &str,
    target_json: &str,
    candidates_json: &str,
) -> String {
    let parsed = (|| -> chimera_core::Result<chimera_core::ExecutionPlan> {
        let host: HostCapabilities = serde_json::from_str(host_json).map_err(|err| {
            ChimeraError::invalid_argument(format!("invalid host JSON: {err}"))
        })?;
        let target: TargetSpec = serde_json::from_str(target_json).map_err(|err| {
            ChimeraError::invalid_argument(format!("invalid target JSON: {err}"))
        })?;
        let candidates: Vec<RuntimeCandidate> =
            serde_json::from_str(candidates_json).map_err(|err| {
                ChimeraError::invalid_argument(format!("invalid candidates JSON: {err}"))
            })?;
        Ok(rank_candidates(&host, &target, &candidates))
    })();
    run(parsed)
}

/// The compiled Python extension module (`chimera._chimera_rust`).
#[pymodule]
fn _chimera_rust(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", CORE_VERSION)?;
    module.add("ENGINE_NAME", ENGINE_NAME)?;
    module.add("MAX_INPUT_BYTES", MAX_INPUT_BYTES)?;
    module.add_function(wrap_pyfunction!(inspect_path_json, module)?)?;
    module.add_function(wrap_pyfunction!(inspect_bytes_json, module)?)?;
    module.add_function(wrap_pyfunction!(core_info_json, module)?)?;
    module.add_function(wrap_pyfunction!(host_capabilities_json, module)?)?;
    module.add_function(wrap_pyfunction!(compatibility_statuses_json, module)?)?;
    module.add_function(wrap_pyfunction!(rank_candidates_json, module)?)?;
    Ok(())
}
