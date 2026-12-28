//! Thin SDLC wrapper around `lattice_workflow_contract::rising_tide` enforcing
//! non-substitutable multi-host promotion gates.

use kiln_domain::Blake3Hex64;
use lattice_workflow_contract::Identity;
pub use lattice_workflow_contract::rising_tide::{
    EvidenceProvenanceClass, HostEndpointObservation, RISING_TIDE_GATE_SCHEMA,
    RisingTideGateVerdict, RisingTidePromotionGate, RisingTideViolation, RisingTideViolationCode,
    StageEvidenceObservation, StageExecutionStatus, evaluate_rising_tide_promotion_gate,
    is_forbidden_shell_glue_executable,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum distinct physical hosts required for a multi-host Rising-Tide promotion gate.
pub const MIN_MULTI_HOST_PHYSICAL_HOSTS: u16 = 2;

/// SDLC promotion profile selecting a non-substitutable Rising-Tide gate policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "profile", rename_all = "snake_case")]
pub enum PromotionProfile {
    /// Fresh execution on at least `min_distinct_physical_hosts` independent physical hosts (`>= 2`).
    FleetMultiHost { min_distinct_physical_hosts: u16 },
    /// Deterministic `ChaosControl` VM qualification (cannot substitute for physical host or vice versa).
    ChaosControlVm,
    /// Hermetic local VM qualification (cannot substitute for `ChaosControl` or physical host).
    HermeticLocalVm,
}

/// Content-addressed SDLC promotion assessment returned by [`evaluate_sdlc_promotion`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdlcPromotionAssessment {
    pub schema: String,
    pub candidate_id: String,
    pub workflow_identity: Identity,
    pub profile: PromotionProfile,
    pub gate: RisingTidePromotionGate,
    pub verdict: RisingTideGateVerdict,
    pub assessment_digest: Blake3Hex64,
}

/// Typed fail-closed error for SDLC Rising-Tide promotion evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum PromotionError {
    #[error("candidate_id must not be empty")]
    EmptyCandidateId,
    #[error(
        "multi-host promotion requires at least {minimum} distinct physical hosts, got {requested}"
    )]
    InsufficientMultiHostFloor { requested: u16, minimum: u16 },
    #[error("Rising-Tide promotion gate refused candidate `{candidate_id}` with {} violation(s)", violations.len())]
    GateRefused {
        candidate_id: String,
        violations: Vec<RisingTideViolation>,
    },
}

/// Construct the canonical `RisingTidePromotionGate` for a [`PromotionProfile`].
///
/// Fails closed if `FleetMultiHost` requests fewer than [`MIN_MULTI_HOST_PHYSICAL_HOSTS`] hosts.
pub fn build_promotion_gate(
    profile: PromotionProfile,
) -> Result<RisingTidePromotionGate, PromotionError> {
    match profile {
        PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts,
        } => {
            if min_distinct_physical_hosts < MIN_MULTI_HOST_PHYSICAL_HOSTS {
                return Err(PromotionError::InsufficientMultiHostFloor {
                    requested: min_distinct_physical_hosts,
                    minimum: MIN_MULTI_HOST_PHYSICAL_HOSTS,
                });
            }
            Ok(RisingTidePromotionGate::fresh_multi_host(
                min_distinct_physical_hosts,
            ))
        }
        PromotionProfile::ChaosControlVm => Ok(RisingTidePromotionGate::chaos_control_vm()),
        PromotionProfile::HermeticLocalVm => Ok(RisingTidePromotionGate::hermetic_local_vm()),
    }
}

/// Returns `true` strictly when `observed` provenance satisfies `required` without cross-class
/// substitution.
pub const fn provenance_satisfies_strict(
    observed: EvidenceProvenanceClass,
    required: EvidenceProvenanceClass,
) -> bool {
    observed.satisfies(required)
}

/// Evaluate observed workflow stage evidence against the selected [`PromotionProfile`] and
/// emit a deterministic, content-addressed [`SdlcPromotionAssessment`].
pub fn evaluate_sdlc_promotion(
    candidate_id: &str,
    workflow_identity: &Identity,
    profile: PromotionProfile,
    observations: &[StageEvidenceObservation],
) -> Result<SdlcPromotionAssessment, PromotionError> {
    let trimmed_candidate = candidate_id.trim();
    if trimmed_candidate.is_empty() {
        return Err(PromotionError::EmptyCandidateId);
    }
    let gate = build_promotion_gate(profile)?;
    let verdict = evaluate_rising_tide_promotion_gate(&gate, observations);
    let assessment_digest =
        compute_assessment_digest(trimmed_candidate, workflow_identity, &gate, &verdict);

    Ok(SdlcPromotionAssessment {
        schema: RISING_TIDE_GATE_SCHEMA.to_owned(),
        candidate_id: trimmed_candidate.to_owned(),
        workflow_identity: workflow_identity.clone(),
        profile,
        gate,
        verdict,
        assessment_digest,
    })
}

/// Enforce fail-closed promotion gating: returns `Ok(())` only if `assessment.verdict.is_promoted()`.
pub fn require_promoted(assessment: &SdlcPromotionAssessment) -> Result<(), PromotionError> {
    if assessment.verdict.is_promoted() {
        Ok(())
    } else {
        Err(PromotionError::GateRefused {
            candidate_id: assessment.candidate_id.clone(),
            violations: assessment.verdict.violations.clone(),
        })
    }
}

fn compute_assessment_digest(
    candidate_id: &str,
    workflow_identity: &Identity,
    gate: &RisingTidePromotionGate,
    verdict: &RisingTideGateVerdict,
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.rising-tide.assessment.v1\0");
    hasher.update(RISING_TIDE_GATE_SCHEMA.as_bytes());
    hasher.update(b"\0");
    hasher.update(candidate_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(workflow_identity.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(gate.required_provenance.as_str().as_bytes());
    hasher.update(&gate.min_distinct_physical_hosts.to_le_bytes());
    hasher.update(&[
        u8::from(gate.forbid_shell_glue),
        u8::from(gate.require_non_claims),
        u8::from(gate.fail_closed_on_stage_error),
        u8::from(verdict.promoted),
    ]);
    hasher.update(&verdict.observed_stage_count.to_le_bytes());
    hasher.update(&verdict.distinct_physical_host_count.to_le_bytes());
    hasher.update(&verdict.distinct_routable_address_count.to_le_bytes());
    for violation in &verdict.violations {
        hasher.update(b"\x1f");
        hasher.update(violation.code.as_code().as_bytes());
        if let Some(stage_id) = &violation.stage_id {
            hasher.update(b":");
            hasher.update(stage_id.as_bytes());
        }
        hasher.update(b":");
        hasher.update(violation.detail.as_bytes());
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}
