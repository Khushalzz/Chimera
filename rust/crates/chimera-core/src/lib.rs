//! `chimera-core` — typed models, structured errors and the pure candidate
//! planner shared by the Chimera Rust inspector and its Python bindings.
//!
//! This crate contains no `unsafe` code.
//!
//! Phase 3 scope: binary inspection and planning *models* only. The native
//! binary translator (decoder / IR / JIT / AOT) is **not** implemented here.

#![forbid(unsafe_code)]

pub mod error;
pub mod model;
pub mod planner;

pub use error::{ChimeraError, ErrorCode, Result};
pub use model::{
    Arch, BinaryKind, CandidateAssessment, CompatibilityStatus, DescriptorCounts, DosDetails,
    Endianness, ExecutableFormat, ExecutionPlan, HostCapabilities, InspectionDetails, MachSlice,
    OperatingSystem, RuntimeCandidate, TargetSpec, WasmDetails,
};
pub use planner::rank_candidates;

/// Version of the Rust core crates (`chimera-core`, `chimera-binary`,
/// `chimera-bindings` share one workspace version).
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Name reported as the inspection engine when the Rust core answered.
pub const ENGINE_NAME: &str = "chimera-rust-core";
