//! Deterministic, side-effect-free candidate assessment.
//!
//! Phase 3 keeps execution routing in Python (`chimera.router`). This module
//! provides the typed model and a pure ranking function for the future Rust
//! planner; it never launches anything and never marks a plan executable.

use crate::model::{
    CandidateAssessment, CompatibilityStatus, ExecutionPlan, HostCapabilities, RuntimeCandidate,
    TargetSpec,
};

/// Assess candidates in order and select the first eligible one.
///
/// Eligibility requires:
/// 1. a status other than `RuntimeUnavailable` or `Unsupported`;
/// 2. a format match with the inspected target;
/// 3. an architecture overlap with the target;
/// 4. a host-OS match when the candidate declares one.
pub fn rank_candidates(
    host: &HostCapabilities,
    target: &TargetSpec,
    candidates: &[RuntimeCandidate],
) -> ExecutionPlan {
    let mut assessments = Vec::with_capacity(candidates.len());
    let mut chosen: Option<String> = None;

    for candidate in candidates {
        let outcome = assess(host, target, candidate);
        if outcome.eligible && chosen.is_none() {
            chosen = Some(candidate.backend.clone());
        }
        assessments.push(CandidateAssessment {
            backend: candidate.backend.clone(),
            status: candidate.status,
            eligible: outcome.eligible,
            reason: outcome.reason,
        });
    }

    let reason = match &chosen {
        Some(backend) => format!("selected {backend}: first eligible candidate"),
        None => format!(
            "no eligible runtime candidate for {} on {}/{}",
            target.format.as_str(),
            host.os,
            host.arch.as_str()
        ),
    };

    ExecutionPlan {
        format: target.format,
        target_os: target.target_os,
        architectures: target.architectures.clone(),
        host_os: host.os.clone(),
        host_arch: host.arch.clone(),
        backend: chosen,
        reason,
        candidates: assessments,
        executes_guest: false,
    }
}

struct Assessment {
    eligible: bool,
    reason: String,
}

fn assess(
    host: &HostCapabilities,
    target: &TargetSpec,
    candidate: &RuntimeCandidate,
) -> Assessment {
    use CompatibilityStatus::*;
    let reject = |reason: String| Assessment {
        eligible: false,
        reason,
    };
    if matches!(candidate.status, RuntimeUnavailable | Unsupported) {
        return reject(format!("status is {}", status_label(candidate.status)));
    }
    if !candidate.formats.contains(&target.format) {
        return reject(format!(
            "backend does not handle {}",
            target.format.as_str()
        ));
    }
    let arch_match = candidate
        .architectures
        .iter()
        .any(|arch| target.architectures.contains(arch));
    if !arch_match {
        return reject("no architecture overlap with target".to_string());
    }
    if let Some(required_os) = candidate.host_os {
        if required_os.as_str() != host.os {
            return reject(format!(
                "requires host OS {}, host is {}",
                required_os.as_str(),
                host.os
            ));
        }
    }
    Assessment {
        eligible: true,
        reason: format!("eligible ({})", status_label(candidate.status)),
    }
}

fn status_label(status: CompatibilityStatus) -> &'static str {
    match status {
        CompatibilityStatus::Verified => "Verified",
        CompatibilityStatus::ImplementedUnverified => "Implemented but unverified",
        CompatibilityStatus::Experimental => "Experimental",
        CompatibilityStatus::RuntimeUnavailable => "Runtime unavailable",
        CompatibilityStatus::Unsupported => "Unsupported",
    }
}
