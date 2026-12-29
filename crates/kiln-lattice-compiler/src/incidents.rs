//! Pure Lattice failed-run incident ingestion into deterministic Mneme incident signals.

use kiln_domain::Blake3Hex64;
pub use lattice_core::temporal::{RetryDecision, RetryError, RetryPolicy, evaluate_retry};
use lattice_workflow_contract::{Identity, Label};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::compiler::WorkflowKind;
use crate::{bail_if, dto, h_put, mk};

pub const MNEME_INCIDENT_SIGNAL_SCHEMA: &str = "kiln2.mneme-incident-signal.v1";
pub const MAX_INCIDENT_SUMMARY_CHARS: usize = 512;
pub const DEFAULT_NON_RETRYABLE_ERROR_CODES: [&str; 6] = [
    "E_RT_PROVENANCE_SUBSTITUTION",
    "E_RT_SHELL_GLUE_FORBIDDEN",
    "E_SECRET_SCREEN_VIOLATION",
    "E_VEIN_WEAKER_DRIFT",
    "E_BAN5_MISSING_DENY_RECEIPT",
    "E_RAFT_QUORUM_BREACHED",
];

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Transient,
    Terminal,
    CriticalUncertain,
}

dto! {
    pub struct LatticeRunIncident {
        pub workflow_kind: WorkflowKind, pub request_identity: Identity, pub execution_identity: Identity,
        pub failed_node_id: Label, pub attempt_number: u32, pub error_code: String, pub error_summary: String,
        pub effect_uncertain: bool, pub observed_at_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")] pub repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] pub host: Option<String>,
    }
    pub struct MnemeIncidentSignal {
        pub schema: String, pub fingerprint: Blake3Hex64, pub occurrence_digest: Blake3Hex64,
        pub workflow_kind: WorkflowKind, pub request_identity: Identity, pub execution_identity: Identity,
        pub failed_node_id: Label, pub attempt_number: u32, pub error_code: String, pub error_summary: String,
        pub effect_uncertain: bool, pub observed_at_ms: u64, pub severity: IncidentSeverity,
        pub retry_decision: RetryDecision, pub requires_operator_attention: bool,
    }
}

#[derive(Clone, Debug, PartialEq, Error)]
pub enum IncidentError {
    #[error("incident field `{0}` must not be empty")]
    EmptyField(&'static str),
    #[error("retry policy evaluation failed: {0}")]
    RetryEvaluation(#[from] RetryError),
}

pub fn default_sdlc_retry_policy() -> RetryPolicy {
    mk! { RetryPolicy {
        max_attempts: 3, initial_interval_ms: 2_000, backoff_coefficient: 2.0, max_interval_ms: 60_000, jitter: true,
        non_retryable_error_codes: DEFAULT_NON_RETRYABLE_ERROR_CODES.iter().map(|c| (*c).to_owned()).collect(),
    } }
}

pub fn compute_incident_fingerprint(inc: &LatticeRunIncident) -> Blake3Hex64 {
    let pts = [
        inc.workflow_kind.as_str().as_bytes(),
        inc.failed_node_id.as_str().as_bytes(),
        inc.error_code.trim().as_bytes(),
        inc.repo.as_deref().map_or("", str::trim).as_bytes(),
        inc.host.as_deref().map_or("", str::trim).as_bytes(),
    ];
    crate::b3_done(&crate::b3_init(
        b"kiln2.mneme.incident-fingerprint.v1\0",
        &pts,
    ))
}

pub fn ingest_failed_run_incident(
    inc: &LatticeRunIncident,
    policy: &RetryPolicy,
) -> Result<MnemeIncidentSignal, IncidentError> {
    let error_code = inc.error_code.trim();
    bail_if! { error_code.is_empty(), IncidentError::EmptyField("error_code") };
    let error_summary: String = inc
        .error_summary
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_INCIDENT_SUMMARY_CHARS)
        .collect();
    bail_if! { error_summary.is_empty(), IncidentError::EmptyField("error_summary") };
    let fingerprint = compute_incident_fingerprint(inc);
    let occurrence_digest = compute_occurrence_digest(inc, &fingerprint, error_code);
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *occurrence_digest.as_bytes();
    let seed = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let retry_decision = evaluate_retry(
        policy,
        inc.attempt_number,
        error_code,
        inc.effect_uncertain,
        seed,
    )?;
    let (severity, requires_operator_attention) = match retry_decision {
        RetryDecision::RetryAfterMs(_) => (IncidentSeverity::Transient, false),
        RetryDecision::StopNonRetryable | RetryDecision::StopBudgetExhausted => {
            (IncidentSeverity::Terminal, true)
        }
        RetryDecision::StopUncertainEffect => (IncidentSeverity::CriticalUncertain, true),
    };
    Ok(mk! { MnemeIncidentSignal {
        schema: MNEME_INCIDENT_SIGNAL_SCHEMA.to_owned(), fingerprint, occurrence_digest,
        workflow_kind: inc.workflow_kind, request_identity: inc.request_identity.clone(),
        execution_identity: inc.execution_identity.clone(), failed_node_id: inc.failed_node_id.clone(),
        attempt_number: inc.attempt_number, error_code: error_code.to_owned(), error_summary,
        effect_uncertain: inc.effect_uncertain, observed_at_ms: inc.observed_at_ms,
        severity, retry_decision, requires_operator_attention,
    } })
}

fn compute_occurrence_digest(
    inc: &LatticeRunIncident,
    fp: &Blake3Hex64,
    code: &str,
) -> Blake3Hex64 {
    let mut h = blake3::Hasher::new();
    h_put! { h, b"kiln2.mneme.incident-occurrence.v1\0", fp.as_bytes(), b"\0", inc.request_identity.as_str().as_bytes(), b"\0", inc.execution_identity.as_str().as_bytes(), &inc.attempt_number.to_le_bytes(), &inc.observed_at_ms.to_le_bytes(), &[u8::from(inc.effect_uncertain), 0], code.as_bytes() };
    crate::b3_done(&h)
}
