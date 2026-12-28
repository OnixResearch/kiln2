//! Fail-closed Rising-Tide Mandate projection combining `lattice-workflow-contract::rising_tide`
//! promotion gates with `artifact-auth-core` canonical policy/subject binding.
//!
//! Performs zero persistence, zero network I/O, and zero clock access.

use std::collections::BTreeSet;

pub use artifact_auth_core::{
    ALGORITHM_BLAKE3, ALGORITHM_ED25519, ArtifactRef, ArtifactStatement, AuthenticationDecision,
    AuthenticationIssue, AuthenticationPolicy, AuthenticationScope, CryptographicObservation,
    ED25519_PUBLIC_KEY_PROFILE_V1, KeyCurrentness, POLICY_SCHEMA_V1, STATEMENT_SCHEMA_V1,
    SignatureEvidence, TrustedKeyObservation,
};
use artifact_auth_core::{
    MAX_TEXT_BYTES, evaluate_authentication, policy_identity, required_non_claims,
    statement_identity,
};
use kiln_domain::Blake3Hex64;
use kiln_domain::capabilities::NIX_STORE_PREFIX;
pub use lattice_workflow_contract::rising_tide::{
    EvidenceProvenanceClass, HostEndpointObservation, RISING_TIDE_GATE_SCHEMA,
    RisingTideGateVerdict, RisingTidePromotionGate, RisingTideViolation, RisingTideViolationCode,
    StageEvidenceObservation, StageExecutionStatus, evaluate_rising_tide_promotion_gate,
    is_forbidden_shell_glue_executable,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical wire schema identifier for [`RisingTideMandateProjection`].
pub const RISING_TIDE_MANDATE_VIEW_SCHEMA: &str = "kiln2.rising-tide-mandate-view.v1";
/// Canonical `artifact-auth-core` signature domain for Rising-Tide mandate bindings.
pub const MANDATE_AUTH_DOMAIN: &str = "kiln2.rising-tide-mandate.v1";
/// Canonical `artifact-auth-core` purpose for Rising-Tide mandate bindings.
pub const MANDATE_AUTH_PURPOSE: &str = "rising-tide-promotion-gate";
/// Canonical `artifact-auth-core` profile identifier for Rising-Tide mandate bindings.
pub const MANDATE_AUTH_PROFILE_ID: &str = "kiln2.rising-tide-mandate-auth.v1";
/// Canonical `ArtifactRef` profile for the projected Rising-Tide verdict subject.
pub const MANDATE_SUBJECT_PROFILE: &str = "kiln2.rising-tide-verdict.v1";
/// Canonical `ArtifactRef` profile for the Rising-Tide gate policy parent reference.
pub const MANDATE_GATE_PARENT_PROFILE: &str = "kiln2.rising-tide-gate-policy.v1";
/// Canonical `ArtifactRef` profile for the verifier context reference.
pub const MANDATE_VERIFIER_CONTEXT_PROFILE: &str = "kiln2.rising-tide-verifier-context.v1";

const UNBOUND_NON_CLAIM: &str =
    "operator-projection-without-signatures-does-not-prove-cryptographic-auth";

/// Authentication binding outcome produced via `artifact-auth-core`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateAuthBindingMode {
    /// Canonical `artifact-auth-core` scope/subject identity computed without signature evidence.
    SubjectBoundUnverified,
    /// Supplied `artifact-auth-core` policy and signature threshold verified cleanly.
    Authenticated,
    /// Supplied `artifact-auth-core` policy or signature evidence failed fail-closed verification.
    AuthenticationDenied,
}

impl MandateAuthBindingMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SubjectBoundUnverified => "subject_bound_unverified",
            Self::Authenticated => "authenticated",
            Self::AuthenticationDenied => "authentication_denied",
        }
    }
}

/// Optional authentic `artifact-auth-core` policy and signature evidence for a mandate projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateAuthEvidence {
    pub policy: AuthenticationPolicy,
    pub evidence: Vec<SignatureEvidence>,
}

/// Deterministic `artifact-auth-core` subject/policy binding attached to a mandate projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateAuthBinding {
    pub mode: MandateAuthBindingMode,
    pub scope: AuthenticationScope,
    pub scope_statement_blake3: Blake3Hex64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_blake3: Option<Blake3Hex64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<AuthenticationDecision>,
}

/// Typed fail-closed error for Rising-Tide mandate projection construction.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum MandateProjectionError {
    #[error("mandate subject_id must be non-empty, <= {MAX_TEXT_BYTES} bytes, and control-free")]
    InvalidSubjectId,
    #[error("artifact-auth-core canonical statement validation failed: {0}")]
    AuthStatementInvalid(String),
    #[error("artifact-auth-core produced a non-canonical BLAKE3 digest")]
    InvalidAuthDigest,
}

/// Deterministic read-only Rising-Tide Mandate operator projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RisingTideMandateProjection {
    pub schema: String,
    pub subject_id: String,
    pub gate_schema: String,
    pub gate: RisingTidePromotionGate,
    pub verdict: RisingTideGateVerdict,
    pub auth_binding: MandateAuthBinding,
    pub non_claims: Vec<String>,
    pub mantle_native: bool,
    pub forbid_cross_class_substitution: bool,
    pub promoted: bool,
    pub violation_count: usize,
    pub projection_digest: Blake3Hex64,
}

/// Build the canonical `artifact-auth-core` [`AuthenticationScope`] binding a Rising-Tide gate
/// policy and its evaluated verdict to `subject_id`.
pub fn build_mandate_auth_scope(
    subject_id: &str,
    gate: &RisingTidePromotionGate,
    verdict: &RisingTideGateVerdict,
) -> AuthenticationScope {
    let gate_digest = compute_gate_digest(gate);
    let verdict_digest = compute_verdict_digest(subject_id, verdict);
    let context_digest = compute_verifier_context_digest(subject_id, gate_digest);

    AuthenticationScope {
        domain: MANDATE_AUTH_DOMAIN.to_owned(),
        purpose: MANDATE_AUTH_PURPOSE.to_owned(),
        profile_id: MANDATE_AUTH_PROFILE_ID.to_owned(),
        subject: ArtifactRef {
            profile: MANDATE_SUBJECT_PROFILE.to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: verdict_digest.to_hex(),
        },
        parents: vec![ArtifactRef {
            profile: MANDATE_GATE_PARENT_PROFILE.to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: gate_digest.to_hex(),
        }],
        verifier_context: ArtifactRef {
            profile: MANDATE_VERIFIER_CONTEXT_PROFILE.to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: context_digest.to_hex(),
        },
    }
}

/// Project a [`RisingTidePromotionGate`], observed stage evidence, and optional
/// `artifact-auth-core` policy/signature evidence into a deterministic, fail-closed
/// [`RisingTideMandateProjection`].
pub fn project_rising_tide_mandate(
    subject_id: &str,
    gate: &RisingTidePromotionGate,
    observations: &[StageEvidenceObservation],
    auth: Option<&MandateAuthEvidence>,
) -> Result<RisingTideMandateProjection, MandateProjectionError> {
    let trimmed_subject = subject_id.trim();
    if trimmed_subject.is_empty()
        || trimmed_subject.len() > MAX_TEXT_BYTES
        || trimmed_subject.chars().any(char::is_control)
    {
        return Err(MandateProjectionError::InvalidSubjectId);
    }

    let verdict = evaluate_rising_tide_promotion_gate(gate, observations);
    let scope = build_mandate_auth_scope(trimmed_subject, gate, &verdict);
    let scope_statement_blake3 = compute_scope_statement_digest(&scope)?;
    let (auth_binding, auth_passed, auth_violation_count) =
        evaluate_mandate_auth_binding(scope, scope_statement_blake3, auth)?;

    let non_claims = collect_canonical_non_claims(observations, &auth_binding);
    let mantle_native = !observations.is_empty()
        && gate.forbid_shell_glue
        && observations.iter().all(|obs| {
            !is_forbidden_shell_glue_executable(&obs.executable)
                && !is_nix_dependent_executable(&obs.executable)
        });
    let forbid_cross_class_substitution = true;
    let violation_count = verdict
        .violations
        .len()
        .saturating_add(auth_violation_count);
    let promoted = verdict.is_promoted() && auth_passed && violation_count == 0;

    let projection_digest = compute_projection_digest(&ProjectionDigestInput {
        subject_id: trimmed_subject,
        gate,
        verdict: &verdict,
        auth_binding: &auth_binding,
        non_claims: &non_claims,
        mantle_native,
        forbid_cross_class_substitution,
        promoted,
        violation_count,
    });

    Ok(RisingTideMandateProjection {
        schema: RISING_TIDE_MANDATE_VIEW_SCHEMA.to_owned(),
        subject_id: trimmed_subject.to_owned(),
        gate_schema: RISING_TIDE_GATE_SCHEMA.to_owned(),
        gate: gate.clone(),
        verdict,
        auth_binding,
        non_claims,
        mantle_native,
        forbid_cross_class_substitution,
        promoted,
        violation_count,
        projection_digest,
    })
}

fn evaluate_mandate_auth_binding(
    scope: AuthenticationScope,
    scope_statement_blake3: Blake3Hex64,
    auth: Option<&MandateAuthEvidence>,
) -> Result<(MandateAuthBinding, bool, usize), MandateProjectionError> {
    let Some(auth_evidence) = auth else {
        return Ok((
            MandateAuthBinding {
                mode: MandateAuthBindingMode::SubjectBoundUnverified,
                scope,
                scope_statement_blake3,
                policy_blake3: None,
                decision: None,
            },
            true,
            0,
        ));
    };
    let policy_blake3 = policy_identity(&auth_evidence.policy)
        .ok()
        .map(|hex| Blake3Hex64::parse(&hex).map_err(|_| MandateProjectionError::InvalidAuthDigest))
        .transpose()?;
    let decision = evaluate_authentication(&auth_evidence.policy, &scope, &auth_evidence.evidence);
    let passed = decision.passed;
    let issue_count = decision.issues.len();
    let mode = if passed {
        MandateAuthBindingMode::Authenticated
    } else {
        MandateAuthBindingMode::AuthenticationDenied
    };
    Ok((
        MandateAuthBinding {
            mode,
            scope,
            scope_statement_blake3,
            policy_blake3,
            decision: Some(decision),
        },
        passed,
        issue_count,
    ))
}

fn compute_scope_statement_digest(
    scope: &AuthenticationScope,
) -> Result<Blake3Hex64, MandateProjectionError> {
    let statement = ArtifactStatement {
        schema: STATEMENT_SCHEMA_V1.to_owned(),
        scope: scope.clone(),
        producer_id: "kiln2-projections".to_owned(),
        key_id: "scope-binding".to_owned(),
        key_identity: ArtifactRef {
            profile: ED25519_PUBLIC_KEY_PROFILE_V1.to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: Blake3Hex64::hash_bytes(b"kiln2.rising-tide.scope-binding-key.v1").to_hex(),
        },
    };
    let hex = statement_identity(&statement).map_err(|issues| {
        let joined = issues
            .into_iter()
            .map(|item| format!("{}@{}", item.code, item.field))
            .collect::<Vec<_>>()
            .join(", ");
        MandateProjectionError::AuthStatementInvalid(joined)
    })?;
    Blake3Hex64::parse(&hex).map_err(|_| MandateProjectionError::InvalidAuthDigest)
}

fn collect_canonical_non_claims(
    observations: &[StageEvidenceObservation],
    auth_binding: &MandateAuthBinding,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for obs in observations {
        for claim in &obs.non_claims {
            let trimmed = claim.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_owned());
            }
        }
    }
    if let Some(decision) = &auth_binding.decision {
        for claim in &decision.non_claims {
            set.insert(claim.clone());
        }
    } else {
        for claim in required_non_claims() {
            set.insert(claim);
        }
        set.insert(UNBOUND_NON_CLAIM.to_owned());
    }
    set.into_iter().collect()
}

fn is_nix_dependent_executable(executable: &str) -> bool {
    let trimmed = executable.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some(first) = trimmed.split_whitespace().next() else {
        return true;
    };
    let unquoted = first.trim_matches(['"', '\'']);
    if unquoted.starts_with(NIX_STORE_PREFIX) {
        return true;
    }
    let Some(basename) = unquoted.rsplit(['/', '\\']).find(|seg| !seg.is_empty()) else {
        return true;
    };
    let lower = basename.to_ascii_lowercase();
    lower == "nix" || lower.starts_with("nix-")
}

fn compute_gate_digest(gate: &RisingTidePromotionGate) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.rising-tide.gate.v1\0");
    hasher.update(RISING_TIDE_GATE_SCHEMA.as_bytes());
    hasher.update(b"\0");
    hasher.update(gate.required_provenance.as_str().as_bytes());
    hasher.update(&gate.min_distinct_physical_hosts.to_le_bytes());
    hasher.update(&[
        u8::from(gate.forbid_shell_glue),
        u8::from(gate.require_non_claims),
        u8::from(gate.fail_closed_on_stage_error),
    ]);
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

fn compute_verdict_digest(subject_id: &str, verdict: &RisingTideGateVerdict) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.rising-tide.verdict.v1\0");
    hasher.update(subject_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(verdict.required_provenance.as_str().as_bytes());
    hasher.update(&[u8::from(verdict.promoted)]);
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

fn compute_verifier_context_digest(subject_id: &str, gate_digest: Blake3Hex64) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.rising-tide.verifier-context.v1\0");
    hasher.update(RISING_TIDE_MANDATE_VIEW_SCHEMA.as_bytes());
    hasher.update(b"\0");
    hasher.update(subject_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(gate_digest.as_bytes());
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

struct ProjectionDigestInput<'a> {
    subject_id: &'a str,
    gate: &'a RisingTidePromotionGate,
    verdict: &'a RisingTideGateVerdict,
    auth_binding: &'a MandateAuthBinding,
    non_claims: &'a [String],
    mantle_native: bool,
    forbid_cross_class_substitution: bool,
    promoted: bool,
    violation_count: usize,
}

fn compute_projection_digest(input: &ProjectionDigestInput<'_>) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.rising-tide.mandate-projection.v1\0");
    hasher.update(RISING_TIDE_MANDATE_VIEW_SCHEMA.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.subject_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(compute_gate_digest(input.gate).as_bytes());
    hasher.update(compute_verdict_digest(input.subject_id, input.verdict).as_bytes());
    hasher.update(input.auth_binding.mode.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(input.auth_binding.scope_statement_blake3.as_bytes());
    if let Some(policy_blake3) = input.auth_binding.policy_blake3 {
        hasher.update(b"\x1ep");
        hasher.update(policy_blake3.as_bytes());
    }
    if let Some(decision) = &input.auth_binding.decision {
        hasher.update(b"\x1ed");
        hasher.update(decision.decision_blake3.as_bytes());
    }
    hasher.update(&[
        u8::from(input.mantle_native),
        u8::from(input.forbid_cross_class_substitution),
        u8::from(input.promoted),
    ]);
    let violation_count_u64 = u64::try_from(input.violation_count).unwrap_or(u64::MAX);
    hasher.update(&violation_count_u64.to_le_bytes());
    for claim in input.non_claims {
        hasher.update(b"\x1f");
        hasher.update(claim.as_bytes());
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn multi_host_stage(
        provenance: EvidenceProvenanceClass,
        executable: &str,
    ) -> StageEvidenceObservation {
        StageEvidenceObservation {
            stage_id: "fleet-qualify".to_owned(),
            status: StageExecutionStatus::Passed,
            provenance,
            executable: executable.to_owned(),
            host_endpoints: vec![
                HostEndpointObservation {
                    physical_host_id: "aspen1".to_owned(),
                    routable_address: "10.42.0.11".to_owned(),
                },
                HostEndpointObservation {
                    physical_host_id: "aspen2".to_owned(),
                    routable_address: "10.42.0.12".to_owned(),
                },
            ],
            non_claims: vec![
                "two-host promotion does not prove third-rack WAN partition tolerance".to_owned(),
            ],
        }
    }

    #[test]
    fn multi_host_promotion_passes_deterministically() -> TestResult {
        let gate = RisingTidePromotionGate::fresh_multi_host(2);
        let stages = vec![multi_host_stage(
            EvidenceProvenanceClass::FreshPhysicalHost,
            "kiln2",
        )];

        let proj_a = project_rising_tide_mandate("onix-prod", &gate, &stages, None)?;
        let proj_b = project_rising_tide_mandate("onix-prod", &gate, &stages, None)?;

        assert_eq!(proj_a, proj_b);
        assert_eq!(proj_a.schema, RISING_TIDE_MANDATE_VIEW_SCHEMA);
        assert!(proj_a.promoted);
        assert_eq!(proj_a.violation_count, 0);
        assert!(proj_a.mantle_native);
        assert!(proj_a.forbid_cross_class_substitution);
        assert_eq!(
            proj_a.auth_binding.mode,
            MandateAuthBindingMode::SubjectBoundUnverified
        );
        assert!(
            proj_a
                .non_claims
                .iter()
                .any(|c| c == "authentication-does-not-prove-deployment-safety")
        );
        assert!(proj_a.non_claims.iter().any(|c| {
            c == "two-host promotion does not prove third-rack WAN partition tolerance"
        }));
        Ok(())
    }

    #[test]
    fn cassette_replay_substitution_is_denied_fail_closed() -> TestResult {
        let gate = RisingTidePromotionGate::fresh_multi_host(2);
        let stages = vec![multi_host_stage(
            EvidenceProvenanceClass::CassetteReplay,
            "kiln2",
        )];

        let proj = project_rising_tide_mandate("onix-prod", &gate, &stages, None)?;
        assert!(!proj.promoted);
        assert!(proj.violation_count >= 1);
        assert!(proj.forbid_cross_class_substitution);
        assert!(
            proj.verdict
                .has_violation(RisingTideViolationCode::CassetteReplayNotFresh)
        );
        Ok(())
    }

    #[test]
    fn authentic_policy_and_signature_binding_verifies_and_fails_closed_when_untrusted()
    -> TestResult {
        let gate = RisingTidePromotionGate::fresh_multi_host(2);
        let stages = vec![multi_host_stage(
            EvidenceProvenanceClass::FreshPhysicalHost,
            "kiln2",
        )];
        let verdict = evaluate_rising_tide_promotion_gate(&gate, &stages);
        let scope = build_mandate_auth_scope("onix-prod", &gate, &verdict);

        let key_ref = ArtifactRef {
            profile: ED25519_PUBLIC_KEY_PROFILE_V1.to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: Blake3Hex64::hash_bytes(b"kiln2-operator-key-1").to_hex(),
        };
        let currentness_ref = ArtifactRef {
            profile: "kiln2.key-currentness.v1".to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: Blake3Hex64::hash_bytes(b"currentness-gen-1").to_hex(),
        };
        let policy = AuthenticationPolicy {
            schema: POLICY_SCHEMA_V1.to_owned(),
            profile_id: MANDATE_AUTH_PROFILE_ID.to_owned(),
            threshold: 1,
            trusted_keys: vec![TrustedKeyObservation {
                producer_id: "kiln2-release-authority".to_owned(),
                key_id: "op-key-1".to_owned(),
                key_identity: key_ref.clone(),
                allowed_purposes: vec![MANDATE_AUTH_PURPOSE.to_owned()],
                generation: 1,
                currentness: KeyCurrentness::Current,
                currentness_ref,
            }],
        };

        let valid_auth = MandateAuthEvidence {
            policy: policy.clone(),
            evidence: vec![SignatureEvidence {
                statement: ArtifactStatement {
                    schema: STATEMENT_SCHEMA_V1.to_owned(),
                    scope: scope.clone(),
                    producer_id: "kiln2-release-authority".to_owned(),
                    key_id: "op-key-1".to_owned(),
                    key_identity: key_ref.clone(),
                },
                generation: 1,
                cryptographic: CryptographicObservation {
                    algorithm: ALGORITHM_ED25519.to_owned(),
                    key_identity: key_ref.clone(),
                    verified: true,
                    failure_code: None,
                },
            }],
        };

        let passed = project_rising_tide_mandate("onix-prod", &gate, &stages, Some(&valid_auth))?;
        assert!(passed.promoted);
        assert_eq!(passed.violation_count, 0);
        assert_eq!(
            passed.auth_binding.mode,
            MandateAuthBindingMode::Authenticated
        );
        assert!(passed.auth_binding.policy_blake3.is_some());
        assert!(
            passed
                .auth_binding
                .decision
                .as_ref()
                .is_some_and(|d| d.passed)
        );

        let denied_auth = MandateAuthEvidence {
            policy,
            evidence: vec![SignatureEvidence {
                statement: ArtifactStatement {
                    schema: STATEMENT_SCHEMA_V1.to_owned(),
                    scope,
                    producer_id: "kiln2-release-authority".to_owned(),
                    key_id: "op-key-1".to_owned(),
                    key_identity: key_ref.clone(),
                },
                generation: 1,
                cryptographic: CryptographicObservation {
                    algorithm: ALGORITHM_ED25519.to_owned(),
                    key_identity: key_ref,
                    verified: false,
                    failure_code: Some("ed25519_invalid".to_owned()),
                },
            }],
        };

        let denied = project_rising_tide_mandate("onix-prod", &gate, &stages, Some(&denied_auth))?;
        assert!(!denied.promoted);
        assert!(denied.violation_count >= 1);
        assert_eq!(
            denied.auth_binding.mode,
            MandateAuthBindingMode::AuthenticationDenied
        );
        Ok(())
    }

    #[test]
    fn forbidden_shell_glue_marks_non_mantle_native_and_denies() -> TestResult {
        let gate = RisingTidePromotionGate::fresh_multi_host(2);
        let stages = vec![multi_host_stage(
            EvidenceProvenanceClass::FreshPhysicalHost,
            "bash",
        )];

        let proj = project_rising_tide_mandate("onix-prod", &gate, &stages, None)?;
        assert!(!proj.promoted);
        assert!(!proj.mantle_native);
        assert!(
            proj.verdict
                .has_violation(RisingTideViolationCode::ShellGlueForbidden)
        );
        Ok(())
    }
}
