//! Pure Lattice failed-run incident ingestion into deterministic Mneme incident signals
//! with BLAKE3 fingerprinting and `lattice_core::temporal::evaluate_retry` classification.

use kiln_domain::Blake3Hex64;
pub use lattice_core::temporal::{RetryDecision, RetryError, RetryPolicy, evaluate_retry};
use lattice_workflow_contract::{Identity, Label};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::compiler::WorkflowKind;

/// Canonical wire schema identifier for emitted Mneme incident signals.
pub const MNEME_INCIDENT_SIGNAL_SCHEMA: &str = "kiln2.mneme-incident-signal.v1";
/// Maximum sanitized characters retained in `error_summary`.
pub const MAX_INCIDENT_SUMMARY_CHARS: usize = 512;

/// Non-retryable SDLC error codes in [`default_sdlc_retry_policy`].
pub const DEFAULT_NON_RETRYABLE_ERROR_CODES: [&str; 6] = [
    "E_RT_PROVENANCE_SUBSTITUTION",
    "E_RT_SHELL_GLUE_FORBIDDEN",
    "E_SECRET_SCREEN_VIOLATION",
    "E_VEIN_WEAKER_DRIFT",
    "E_BAN5_MISSING_DENY_RECEIPT",
    "E_RAFT_QUORUM_BREACHED",
];

/// Incident severity derived strictly from `lattice_core::temporal::evaluate_retry`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    /// Failure is eligible for bounded exponential retry.
    Transient,
    /// Failure is non-retryable or exhausted retry budget.
    Terminal,
    /// Side-effect state is uncertain; auto-retry is forbidden and operator reconciliation is required.
    CriticalUncertain,
}

/// Failed Lattice workflow run observation ingested by `kiln2`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatticeRunIncident {
    pub workflow_kind: WorkflowKind,
    pub request_identity: Identity,
    pub execution_identity: Identity,
    pub failed_node_id: Label,
    pub attempt_number: u32,
    pub error_code: String,
    pub error_summary: String,
    pub effect_uncertain: bool,
    pub observed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// Normalized, content-addressed Mneme incident signal with retry classification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MnemeIncidentSignal {
    pub schema: String,
    pub fingerprint: Blake3Hex64,
    pub occurrence_digest: Blake3Hex64,
    pub workflow_kind: WorkflowKind,
    pub request_identity: Identity,
    pub execution_identity: Identity,
    pub failed_node_id: Label,
    pub attempt_number: u32,
    pub error_code: String,
    pub error_summary: String,
    pub effect_uncertain: bool,
    pub observed_at_ms: u64,
    pub severity: IncidentSeverity,
    pub retry_decision: RetryDecision,
    pub requires_operator_attention: bool,
}

/// Typed fail-closed error for incident ingestion.
#[derive(Clone, Debug, PartialEq, Error)]
pub enum IncidentError {
    #[error("incident field `{0}` must not be empty")]
    EmptyField(&'static str),
    #[error("retry policy evaluation failed: {0}")]
    RetryEvaluation(#[from] RetryError),
}

/// Construct the canonical SDLC [`RetryPolicy`] with deterministic jitter and fail-closed
/// non-retryable security/gate error codes.
pub fn default_sdlc_retry_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        initial_interval_ms: 2_000,
        backoff_coefficient: 2.0,
        max_interval_ms: 60_000,
        jitter: true,
        non_retryable_error_codes: DEFAULT_NON_RETRYABLE_ERROR_CODES
            .iter()
            .map(|code| (*code).to_owned())
            .collect(),
    }
}

/// Compute a deterministic BLAKE3 deduplication fingerprint for a [`LatticeRunIncident`].
///
/// The fingerprint binds `(workflow_kind, failed_node_id, normalized_error_code, repo, host)`
/// and deliberately excludes per-attempt IDs and timestamps so repeated occurrences of the
/// same failure mode aggregate under one stable Mneme key.
pub fn compute_incident_fingerprint(incident: &LatticeRunIncident) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.mneme.incident-fingerprint.v1\0");
    hasher.update(incident.workflow_kind.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(incident.failed_node_id.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(incident.error_code.trim().as_bytes());
    hasher.update(b"\0");
    if let Some(repo) = &incident.repo {
        hasher.update(repo.trim().as_bytes());
    }
    hasher.update(b"\0");
    if let Some(host) = &incident.host {
        hasher.update(host.trim().as_bytes());
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

/// Ingest a failed Lattice workflow run incident into a deterministic [`MnemeIncidentSignal`],
/// classifying retryability via `lattice_core::temporal::evaluate_retry`.
pub fn ingest_failed_run_incident(
    incident: &LatticeRunIncident,
    policy: &RetryPolicy,
) -> Result<MnemeIncidentSignal, IncidentError> {
    let error_code = incident.error_code.trim();
    if error_code.is_empty() {
        return Err(IncidentError::EmptyField("error_code"));
    }
    let sanitized_summary = sanitize_summary(&incident.error_summary);
    if sanitized_summary.is_empty() {
        return Err(IncidentError::EmptyField("error_summary"));
    }

    let fingerprint = compute_incident_fingerprint(incident);
    let occurrence_digest = compute_occurrence_digest(incident, &fingerprint, error_code);
    let jitter_seed = seed_from_digest(&occurrence_digest);

    let retry_decision = evaluate_retry(
        policy,
        incident.attempt_number,
        error_code,
        incident.effect_uncertain,
        jitter_seed,
    )?;

    let (severity, requires_operator_attention) = match retry_decision {
        RetryDecision::RetryAfterMs(_) => (IncidentSeverity::Transient, false),
        RetryDecision::StopNonRetryable | RetryDecision::StopBudgetExhausted => {
            (IncidentSeverity::Terminal, true)
        }
        RetryDecision::StopUncertainEffect => (IncidentSeverity::CriticalUncertain, true),
    };

    Ok(MnemeIncidentSignal {
        schema: MNEME_INCIDENT_SIGNAL_SCHEMA.to_owned(),
        fingerprint,
        occurrence_digest,
        workflow_kind: incident.workflow_kind,
        request_identity: incident.request_identity.clone(),
        execution_identity: incident.execution_identity.clone(),
        failed_node_id: incident.failed_node_id.clone(),
        attempt_number: incident.attempt_number,
        error_code: error_code.to_owned(),
        error_summary: sanitized_summary,
        effect_uncertain: incident.effect_uncertain,
        observed_at_ms: incident.observed_at_ms,
        severity,
        retry_decision,
        requires_operator_attention,
    })
}

fn sanitize_summary(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_INCIDENT_SUMMARY_CHARS)
        .collect()
}

fn compute_occurrence_digest(
    incident: &LatticeRunIncident,
    fingerprint: &Blake3Hex64,
    normalized_error_code: &str,
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.mneme.incident-occurrence.v1\0");
    hasher.update(fingerprint.as_bytes());
    hasher.update(b"\0");
    hasher.update(incident.request_identity.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(incident.execution_identity.as_str().as_bytes());
    hasher.update(&incident.attempt_number.to_le_bytes());
    hasher.update(&incident.observed_at_ms.to_le_bytes());
    hasher.update(&[u8::from(incident.effect_uncertain)]);
    hasher.update(b"\0");
    hasher.update(normalized_error_code.as_bytes());
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

const fn seed_from_digest(digest: &Blake3Hex64) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest.as_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}
