//! Thin SDLC wrapper around `lattice_workflow_contract::rising_tide`.

use kiln_domain::Blake3Hex64;
use lattice_workflow_contract::Identity;
pub use lattice_workflow_contract::rising_tide::{
    EvidenceProvenanceClass, HostEndpointObservation, RISING_TIDE_GATE_SCHEMA,
    RisingTideGateVerdict, RisingTidePromotionGate, RisingTideViolation, RisingTideViolationCode,
    StageEvidenceObservation, StageExecutionStatus, evaluate_rising_tide_promotion_gate,
    is_forbidden_shell_glue_executable,
};
use serde::{Deserialize, Serialize};

use crate::{bail_if, dto, err_enum, h_put, mk};

pub const MIN_MULTI_HOST_PHYSICAL_HOSTS: u16 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "profile", rename_all = "snake_case")]
pub enum PromotionProfile {
    FleetMultiHost { min_distinct_physical_hosts: u16 },
    ChaosControlVm,
    HermeticLocalVm,
}

dto! {
    pub struct SdlcPromotionAssessment {
        pub schema: String, pub candidate_id: String, pub workflow_identity: Identity,
        pub profile: PromotionProfile, pub gate: RisingTidePromotionGate,
        pub verdict: RisingTideGateVerdict, pub assessment_digest: Blake3Hex64,
    }
}

err_enum! {
    pub enum PromotionError {
        #[error("candidate_id must not be empty")] EmptyCandidateId,
        #[error("multi-host promotion requires at least {minimum} distinct physical hosts, got {requested}")]
        InsufficientMultiHostFloor { requested: u16, minimum: u16 },
        #[error("Rising-Tide promotion gate refused candidate `{candidate_id}` with {} violation(s)", violations.len())]
        GateRefused { candidate_id: String, violations: Vec<RisingTideViolation> },
    }
}

pub fn build_promotion_gate(
    profile: PromotionProfile,
) -> Result<RisingTidePromotionGate, PromotionError> {
    match profile {
        PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts: n,
        } if n < MIN_MULTI_HOST_PHYSICAL_HOSTS => Err(
            mk! { PromotionError::InsufficientMultiHostFloor { requested: n, minimum: MIN_MULTI_HOST_PHYSICAL_HOSTS } },
        ),
        PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts: n,
        } => Ok(RisingTidePromotionGate::fresh_multi_host(n)),
        PromotionProfile::ChaosControlVm => Ok(RisingTidePromotionGate::chaos_control_vm()),
        PromotionProfile::HermeticLocalVm => Ok(RisingTidePromotionGate::hermetic_local_vm()),
    }
}

pub const fn provenance_satisfies_strict(
    observed: EvidenceProvenanceClass,
    required: EvidenceProvenanceClass,
) -> bool {
    observed.satisfies(required)
}

pub fn evaluate_sdlc_promotion(
    candidate_id: &str,
    workflow_identity: &Identity,
    profile: PromotionProfile,
    observations: &[StageEvidenceObservation],
) -> Result<SdlcPromotionAssessment, PromotionError> {
    let cid = candidate_id.trim();
    bail_if! { cid.is_empty(), PromotionError::EmptyCandidateId };
    let gate = build_promotion_gate(profile)?;
    let verdict = evaluate_rising_tide_promotion_gate(&gate, observations);
    let assessment_digest = compute_assessment_digest(cid, workflow_identity, &gate, &verdict);
    Ok(mk! { SdlcPromotionAssessment {
        schema: RISING_TIDE_GATE_SCHEMA.to_owned(), candidate_id: cid.to_owned(),
        workflow_identity: workflow_identity.clone(), profile, gate, verdict, assessment_digest,
    } })
}

pub fn require_promoted(assessment: &SdlcPromotionAssessment) -> Result<(), PromotionError> {
    bail_if! { !assessment.verdict.is_promoted(), mk! { PromotionError::GateRefused { candidate_id: assessment.candidate_id.clone(), violations: assessment.verdict.violations.clone() } } };
    Ok(())
}

fn compute_assessment_digest(
    cid: &str,
    wf_id: &Identity,
    gate: &RisingTidePromotionGate,
    verdict: &RisingTideGateVerdict,
) -> Blake3Hex64 {
    let mut h = blake3::Hasher::new();
    h_put! { h, b"kiln2.rising-tide.assessment.v1\0", RISING_TIDE_GATE_SCHEMA.as_bytes(), b"\0", cid.as_bytes(), b"\0", wf_id.as_str().as_bytes(), b"\0", gate.required_provenance.as_str().as_bytes(), &gate.min_distinct_physical_hosts.to_le_bytes(), &[u8::from(gate.forbid_shell_glue), u8::from(gate.require_non_claims), u8::from(gate.fail_closed_on_stage_error), u8::from(verdict.promoted)], &verdict.observed_stage_count.to_le_bytes(), &verdict.distinct_physical_host_count.to_le_bytes(), &verdict.distinct_routable_address_count.to_le_bytes() };
    for v in &verdict.violations {
        h_put! { h, b"\x1f", v.code.as_code().as_bytes() };
        if let Some(sid) = &v.stage_id {
            h_put! { h, b":", sid.as_bytes() };
        }
        h_put! { h, b":", v.detail.as_bytes() };
    }
    crate::b3_done(&h)
}
