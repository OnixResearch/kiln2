//! Fail-closed Rising-Tide Mandate projection with `artifact-auth-core` binding.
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

use crate::{hash_domain, hash_nul, hash_tag, hash_usize};

pub const RISING_TIDE_MANDATE_VIEW_SCHEMA: &str = "kiln2.rising-tide-mandate-view.v1";
pub const MANDATE_AUTH_DOMAIN: &str = "kiln2.rising-tide-mandate.v1";
pub const MANDATE_AUTH_PURPOSE: &str = "rising-tide-promotion-gate";
pub const MANDATE_AUTH_PROFILE_ID: &str = "kiln2.rising-tide-mandate-auth.v1";
pub const MANDATE_SUBJECT_PROFILE: &str = "kiln2.rising-tide-verdict.v1";
pub const MANDATE_GATE_PARENT_PROFILE: &str = "kiln2.rising-tide-gate-policy.v1";
pub const MANDATE_VERIFIER_CONTEXT_PROFILE: &str = "kiln2.rising-tide-verifier-context.v1";
const UNBOUND_NON_CLAIM: &str =
    "operator-projection-without-signatures-does-not-prove-cryptographic-auth";
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateAuthBindingMode {
    SubjectBoundUnverified,
    Authenticated,
    AuthenticationDenied,
}
pub type MandateAuthEvidence = kiln_lattice_compiler::MandateAuthAttestation;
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
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum MandateProjectionError {
    #[error("mandate subject_id must be non-empty, <= {MAX_TEXT_BYTES} bytes, and control-free")]
    InvalidSubjectId,
    #[error("artifact-auth-core canonical statement validation failed: {0}")]
    AuthStatementInvalid(String),
    #[error("artifact-auth-core produced a non-canonical BLAKE3 digest")]
    InvalidAuthDigest,
}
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
fn blake3_ref(profile: &str, digest: Blake3Hex64) -> ArtifactRef {
    ArtifactRef {
        profile: profile.to_owned(),
        algorithm: ALGORITHM_BLAKE3.to_owned(),
        digest_hex: digest.to_hex(),
    }
}
pub fn build_mandate_auth_scope(
    subject_id: &str,
    gate: &RisingTidePromotionGate,
    verdict: &RisingTideGateVerdict,
) -> AuthenticationScope {
    let gate_digest = compute_gate_digest(gate);
    let verdict_digest = compute_verdict_digest(subject_id, verdict);
    let context_digest = hash_domain(b"kiln2.rising-tide.verifier-context.v1\0", |h| {
        hash_nul(h, RISING_TIDE_MANDATE_VIEW_SCHEMA);
        hash_nul(h, subject_id);
        h.update(gate_digest.as_bytes());
    });
    AuthenticationScope {
        domain: MANDATE_AUTH_DOMAIN.to_owned(),
        purpose: MANDATE_AUTH_PURPOSE.to_owned(),
        profile_id: MANDATE_AUTH_PROFILE_ID.to_owned(),
        subject: blake3_ref(MANDATE_SUBJECT_PROFILE, verdict_digest),
        parents: vec![blake3_ref(MANDATE_GATE_PARENT_PROFILE, gate_digest)],
        verifier_context: blake3_ref(MANDATE_VERIFIER_CONTEXT_PROFILE, context_digest),
    }
}
pub fn project_rising_tide_mandate(
    subject_id: &str,
    gate: &RisingTidePromotionGate,
    observations: &[StageEvidenceObservation],
    auth: Option<&MandateAuthEvidence>,
) -> Result<RisingTideMandateProjection, MandateProjectionError> {
    use MandateAuthBindingMode as M;
    let subject = subject_id.trim();
    if subject.is_empty() || subject.len() > MAX_TEXT_BYTES || subject.chars().any(char::is_control)
    {
        return Err(MandateProjectionError::InvalidSubjectId);
    }
    let verdict = evaluate_rising_tide_promotion_gate(gate, observations);
    let scope = build_mandate_auth_scope(subject, gate, &verdict);
    let scope_digest = compute_scope_statement_digest(&scope)?;
    let mut auth_binding = MandateAuthBinding {
        mode: M::SubjectBoundUnverified,
        scope,
        scope_statement_blake3: scope_digest,
        policy_blake3: None,
        decision: None,
    };
    let (mut auth_ok, mut auth_issues) = (true, 0usize);
    if let Some(ev) = auth {
        let pid = policy_identity(&ev.policy).ok();
        auth_binding.policy_blake3 = pid.as_deref().map(parse_hex).transpose()?;
        let dec = evaluate_authentication(&ev.policy, &auth_binding.scope, &ev.evidence);
        (auth_ok, auth_issues) = (dec.passed, dec.issues.len());
        let mode = if auth_ok {
            M::Authenticated
        } else {
            M::AuthenticationDenied
        };
        (auth_binding.mode, auth_binding.decision) = (mode, Some(dec));
    }
    let non_claims = collect_non_claims(observations, &auth_binding);
    let mantle_native = !observations.is_empty()
        && gate.forbid_shell_glue
        && observations.iter().all(|o| {
            !is_forbidden_shell_glue_executable(&o.executable) && !is_nix_exec(&o.executable)
        });
    let violation_count = verdict.violations.len().saturating_add(auth_issues);
    let promoted = verdict.is_promoted() && auth_ok && violation_count == 0;
    let mut proj = RisingTideMandateProjection {
        schema: RISING_TIDE_MANDATE_VIEW_SCHEMA.to_owned(),
        subject_id: subject.to_owned(),
        gate_schema: RISING_TIDE_GATE_SCHEMA.to_owned(),
        gate: gate.clone(),
        verdict,
        auth_binding,
        non_claims,
        mantle_native,
        forbid_cross_class_substitution: true,
        promoted,
        violation_count,
        projection_digest: scope_digest,
    };
    proj.projection_digest = compute_projection_digest(&proj);
    Ok(proj)
}
fn parse_hex(hex: &str) -> Result<Blake3Hex64, MandateProjectionError> {
    Blake3Hex64::parse(hex).map_err(|_| MandateProjectionError::InvalidAuthDigest)
}
fn compute_scope_statement_digest(
    scope: &AuthenticationScope,
) -> Result<Blake3Hex64, MandateProjectionError> {
    let key = Blake3Hex64::hash_bytes(b"kiln2.rising-tide.scope-binding-key.v1");
    let stmt = ArtifactStatement {
        schema: STATEMENT_SCHEMA_V1.to_owned(),
        scope: scope.clone(),
        producer_id: "kiln2-projections".to_owned(),
        key_id: "scope-binding".to_owned(),
        key_identity: blake3_ref(ED25519_PUBLIC_KEY_PROFILE_V1, key),
    };
    let hex = statement_identity(&stmt).map_err(|xs| {
        let j = xs
            .into_iter()
            .map(|i| format!("{}@{}", i.code, i.field))
            .collect::<Vec<_>>();
        MandateProjectionError::AuthStatementInvalid(j.join(", "))
    })?;
    parse_hex(&hex)
}
fn collect_non_claims(obs: &[StageEvidenceObservation], b: &MandateAuthBinding) -> Vec<String> {
    let mut set: BTreeSet<String> = obs
        .iter()
        .flat_map(|o| &o.non_claims)
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect();
    if let Some(d) = &b.decision {
        set.extend(d.non_claims.iter().cloned());
    } else {
        set.extend(required_non_claims());
        set.insert(UNBOUND_NON_CLAIM.to_owned());
    }
    set.into_iter().collect()
}
fn is_nix_exec(exe: &str) -> bool {
    let Some(first) = exe.split_whitespace().next() else {
        return true;
    };
    let u = first.trim_matches(['"', '\'']);
    let base = u.rsplit(['/', '\\']).find(|s| !s.is_empty());
    u.starts_with(NIX_STORE_PREFIX)
        || base.is_none_or(|b| {
            b.eq_ignore_ascii_case("nix") || b.to_ascii_lowercase().starts_with("nix-")
        })
}
fn compute_gate_digest(g: &RisingTidePromotionGate) -> Blake3Hex64 {
    hash_domain(b"kiln2.rising-tide.gate.v1\0", |h| {
        hash_nul(h, RISING_TIDE_GATE_SCHEMA);
        h.update(g.required_provenance.as_str().as_bytes());
        h.update(&g.min_distinct_physical_hosts.to_le_bytes());
        let (a, b, c) = (
            g.forbid_shell_glue,
            g.require_non_claims,
            g.fail_closed_on_stage_error,
        );
        h.update(&[u8::from(a), u8::from(b), u8::from(c)]);
    })
}
fn compute_verdict_digest(subject_id: &str, v: &RisingTideGateVerdict) -> Blake3Hex64 {
    hash_domain(b"kiln2.rising-tide.verdict.v1\0", |h| {
        hash_nul(h, subject_id);
        h.update(v.required_provenance.as_str().as_bytes());
        h.update(&[u8::from(v.promoted)]);
        h.update(&v.observed_stage_count.to_le_bytes());
        h.update(&v.distinct_physical_host_count.to_le_bytes());
        h.update(&v.distinct_routable_address_count.to_le_bytes());
        for item in &v.violations {
            hash_tag(h, b"\x1f", item.code.as_code().as_bytes());
            if let Some(id) = &item.stage_id {
                hash_tag(h, b":", id.as_bytes());
            }
            hash_tag(h, b":", item.detail.as_bytes());
        }
    })
}
fn compute_projection_digest(p: &RisingTideMandateProjection) -> Blake3Hex64 {
    use MandateAuthBindingMode as M;
    let mode_str = match p.auth_binding.mode {
        M::SubjectBoundUnverified => "subject_bound_unverified",
        M::Authenticated => "authenticated",
        M::AuthenticationDenied => "authentication_denied",
    };
    hash_domain(b"kiln2.rising-tide.mandate-projection.v1\0", |h| {
        hash_nul(h, RISING_TIDE_MANDATE_VIEW_SCHEMA);
        hash_nul(h, &p.subject_id);
        h.update(compute_gate_digest(&p.gate).as_bytes());
        h.update(compute_verdict_digest(&p.subject_id, &p.verdict).as_bytes());
        hash_nul(h, mode_str);
        h.update(p.auth_binding.scope_statement_blake3.as_bytes());
        if let Some(pb) = p.auth_binding.policy_blake3 {
            hash_tag(h, b"\x1ep", pb.as_bytes());
        }
        if let Some(d) = &p.auth_binding.decision {
            hash_tag(h, b"\x1ed", d.decision_blake3.as_bytes());
        }
        let (a, b, c) = (
            p.mantle_native,
            p.forbid_cross_class_substitution,
            p.promoted,
        );
        h.update(&[u8::from(a), u8::from(b), u8::from(c)]);
        hash_usize(h, p.violation_count);
        for c in &p.non_claims {
            hash_tag(h, b"\x1f", c.as_bytes());
        }
    })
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
