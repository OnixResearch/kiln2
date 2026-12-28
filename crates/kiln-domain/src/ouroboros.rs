//! Pure `#![no_std]` Constitutional Brakes & Previous-Generation Verifier Law for Ouroboros
//! self-hosting and self-healing of `OnixResearch/kiln2`.
//!
//! Enforces five non-bypassable laws so autonomous Lattice loops can never weaken `kiln2`'s own
//! security, formal verification, or supply-chain guardrails:
//! 1. **Channel isolation:** autonomous edits MUST live on `ouroboros/<slug>` (never `main`).
//! 2. **Previous-generation verifier law:** `candidate_gen` MUST differ from `trusted_verifier_gen`
//!    (preventing self-attestation / Anti-Theater Ban 1).
//! 3. **Fuel / circuit breaker:** at most [`MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT`] autonomous
//!    attempts per incident fingerprint before escalating to an operator.
//! 4. **Differential parity + Rising-Tide Mandate:** both shadow parity and non-substitutable
//!    Rising-Tide promotion MUST pass before merge eligibility.
//! 5. **Constitutional TCB freeze:** any changed file under the trusted computing base requires
//!    external human approval AND a passing Ban 5 negative-DENY receipt.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::Blake3Hex64;

/// Canonical schema identifier for Ouroboros constitutional verdicts.
pub const OUROBOROS_CONSTITUTION_SCHEMA: &str = "kiln2.ouroboros-constitution.v1";
/// Required Pijul channel prefix for isolated autonomous Ouroboros patch attempts.
pub const OUROBOROS_CHANNEL_PREFIX: &str = "ouroboros/";
/// Maximum autonomous patch attempts permitted per incident fingerprint before circuit opens.
pub const MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT: u32 = 2;

/// Directory prefixes frozen inside the Constitutional TCB.
pub const CONSTITUTIONAL_TCB_PREFIXES: [&str; 3] = [
    "crates/kiln-conformance/",
    "checks/octet-anti-theater/",
    "verification/vermilion/",
];

/// Exact repository files frozen inside the Constitutional TCB.
pub const CONSTITUTIONAL_TCB_FILES: [&str; 13] = [
    "deny.toml",
    "dylint.toml",
    "mantle.ncl",
    "aspen.ncl",
    "workflows/pre-commit.ncl",
    "workflows/pre-commit-prelude.ncl",
    "crates/kiln-domain/src/capabilities.rs",
    "crates/kiln-domain/src/claims.rs",
    "crates/kiln-domain/src/drain.rs",
    "crates/kiln-domain/src/merge_train.rs",
    "crates/kiln-domain/src/authority.rs",
    "crates/kiln-domain/src/ouroboros.rs",
    "crates/kiln-domain/src/rsi.rs",
];

/// Explicit TCB approval attestation level for Ouroboros proposals touching frozen TCB paths.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcbApprovalAttestation {
    #[default]
    None,
    HumanOnly,
    HumanWithBan5NegativeDeny,
}

impl TcbApprovalAttestation {
    /// Returns `true` ONLY when BOTH external human approval AND Ban 5 negative-DENY are present.
    pub const fn satisfies_tcb_freeze(self) -> bool {
        matches!(self, Self::HumanWithBan5NegativeDeny)
    }
}

/// Input describing one autonomous Ouroboros self-hosting or self-healing candidate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OuroborosCandidate {
    pub incident_fingerprint: Blake3Hex64,
    pub channel_name: String,
    pub trusted_verifier_gen: Blake3Hex64,
    pub candidate_gen: Blake3Hex64,
    pub changed_files: Vec<String>,
    pub prior_attempts: u32,
    pub differential_parity_passed: bool,
    pub rising_tide_promoted: bool,
    pub tcb_approval: TcbApprovalAttestation,
}

/// Fail-closed decision emitted by [`evaluate_ouroboros_proposal`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OuroborosDecision {
    AutonomousMergeAdmitted,
    HumanApprovalRequired {
        tcb_paths: Vec<String>,
    },
    CircuitOpenEscalation {
        prior_attempts: u32,
        max_attempts: u32,
    },
    Rejected {
        reasons: Vec<String>,
    },
}

impl OuroborosDecision {
    /// Returns `true` ONLY when autonomous merge is explicitly admitted.
    pub const fn is_autonomous_admitted(&self) -> bool {
        matches!(self, Self::AutonomousMergeAdmitted)
    }
}

/// Content-addressed constitutional verdict for an Ouroboros candidate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OuroborosVerdict {
    pub schema: String,
    pub channel_name: String,
    pub trusted_verifier_gen: Blake3Hex64,
    pub candidate_gen: Blake3Hex64,
    pub decision: OuroborosDecision,
    pub verdict_digest: Blake3Hex64,
    pub non_claims: Vec<String>,
}

/// Typed validation error for malformed Ouroboros proposals.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum OuroborosError {
    #[error("channel_name must not be empty")]
    EmptyChannel,
    #[error("changed_files must list at least one touched path")]
    EmptyChangedFiles,
}

/// Normalize a repo-relative path and return `true` if it touches the Constitutional TCB
/// (or contains traversal / backslashes, failing closed as TCB).
pub fn is_constitutional_tcb_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return true;
    }
    let normalized = trimmed.strip_prefix("./").unwrap_or(trimmed);
    CONSTITUTIONAL_TCB_FILES.contains(&normalized)
        || CONSTITUTIONAL_TCB_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
}

fn collect_tcb_paths(changed_files: &[String]) -> Vec<String> {
    let mut hits = Vec::new();
    for path in changed_files {
        if is_constitutional_tcb_path(path) {
            hits.push(path.clone());
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

fn compute_verdict_digest(
    candidate: &OuroborosCandidate,
    decision: &OuroborosDecision,
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.ouroboros-constitution.verdict.v1\0");
    hasher.update(candidate.incident_fingerprint.as_bytes());
    hasher.update(b"\0");
    hasher.update(candidate.channel_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(candidate.trusted_verifier_gen.as_bytes());
    hasher.update(b"\0");
    hasher.update(candidate.candidate_gen.as_bytes());
    hasher.update(b"\0");
    match decision {
        OuroborosDecision::AutonomousMergeAdmitted => {
            hasher.update(b"admitted");
        }
        OuroborosDecision::HumanApprovalRequired { tcb_paths } => {
            hasher.update(b"human_required");
            for p in tcb_paths {
                hasher.update(b"\0");
                hasher.update(p.as_bytes());
            }
        }
        OuroborosDecision::CircuitOpenEscalation {
            prior_attempts,
            max_attempts,
        } => {
            hasher.update(b"circuit_open");
            hasher.update(&prior_attempts.to_le_bytes());
            hasher.update(&max_attempts.to_le_bytes());
        }
        OuroborosDecision::Rejected { reasons } => {
            hasher.update(b"rejected");
            for r in reasons {
                hasher.update(b"\0");
                hasher.update(r.as_bytes());
            }
        }
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

fn default_non_claims() -> Vec<String> {
    vec![
        "constitutional verdict does not replace external Ed25519 signature verification"
            .to_string(),
        "autonomous admission does not prove absence of novel logic bugs outside verified invariants"
            .to_string(),
    ]
}

/// Evaluate all 5 Ouroboros constitutional brakes fail-closed.
pub fn evaluate_ouroboros_proposal(
    candidate: &OuroborosCandidate,
) -> Result<OuroborosVerdict, OuroborosError> {
    let channel = candidate.channel_name.trim();
    if channel.is_empty() {
        return Err(OuroborosError::EmptyChannel);
    }
    if candidate.changed_files.is_empty() {
        return Err(OuroborosError::EmptyChangedFiles);
    }

    let mut reasons = Vec::new();
    let suffix = channel.strip_prefix(OUROBOROS_CHANNEL_PREFIX);
    if suffix.is_none_or(|rest| rest.trim().is_empty() || rest == "main") {
        reasons.push(format!(
            "channel `{channel}` must be isolated under `{OUROBOROS_CHANNEL_PREFIX}<slug>`"
        ));
    }
    if candidate.trusted_verifier_gen == candidate.candidate_gen {
        reasons.push(
            "previous-generation verifier law violated: candidate cannot self-attest".to_string(),
        );
    }
    if !candidate.differential_parity_passed {
        reasons.push("differential shadow parity against trusted generation failed".to_string());
    }
    if !candidate.rising_tide_promoted {
        reasons.push("Rising-Tide promotion mandate did not pass".to_string());
    }

    let decision = if !reasons.is_empty() {
        OuroborosDecision::Rejected { reasons }
    } else if candidate.prior_attempts >= MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT {
        OuroborosDecision::CircuitOpenEscalation {
            prior_attempts: candidate.prior_attempts,
            max_attempts: MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT,
        }
    } else {
        let tcb_paths = collect_tcb_paths(&candidate.changed_files);
        if !tcb_paths.is_empty() && !candidate.tcb_approval.satisfies_tcb_freeze() {
            OuroborosDecision::HumanApprovalRequired { tcb_paths }
        } else {
            OuroborosDecision::AutonomousMergeAdmitted
        }
    };

    let verdict_digest = compute_verdict_digest(candidate, &decision);
    Ok(OuroborosVerdict {
        schema: OUROBOROS_CONSTITUTION_SCHEMA.to_string(),
        channel_name: channel.to_string(),
        trusted_verifier_gen: candidate.trusted_verifier_gen,
        candidate_gen: candidate.candidate_gen,
        decision,
        verdict_digest,
        non_claims: default_non_claims(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_candidate() -> OuroborosCandidate {
        OuroborosCandidate {
            incident_fingerprint: Blake3Hex64::hash_bytes(b"incident-1"),
            channel_name: "ouroboros/fix-projection-sort".to_string(),
            trusted_verifier_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-1"),
            candidate_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-2"),
            changed_files: vec!["crates/kiln-projections/src/views.rs".to_string()],
            prior_attempts: 0,
            differential_parity_passed: true,
            rising_tide_promoted: true,
            tcb_approval: TcbApprovalAttestation::None,
        }
    }

    #[test]
    fn clean_non_tcb_candidate_admitted_autonomously() {
        let verdict = evaluate_ouroboros_proposal(&clean_candidate());
        assert!(verdict.is_ok());
        if let Ok(v) = verdict {
            assert!(v.decision.is_autonomous_admitted());
            assert!(!v.non_claims.is_empty());
        }
    }

    #[test]
    fn tcb_paths_freeze_autonomous_merge_until_human_and_ban5() {
        let mut cand = clean_candidate();
        cand.changed_files = vec![
            "deny.toml".to_string(),
            "crates/kiln-conformance/tests/repo_invariants.rs".to_string(),
        ];
        let blocked = evaluate_ouroboros_proposal(&cand);
        assert!(matches!(
            blocked,
            Ok(OuroborosVerdict {
                decision: OuroborosDecision::HumanApprovalRequired { .. },
                ..
            })
        ));

        cand.tcb_approval = TcbApprovalAttestation::HumanOnly;
        assert!(matches!(
            evaluate_ouroboros_proposal(&cand),
            Ok(OuroborosVerdict {
                decision: OuroborosDecision::HumanApprovalRequired { .. },
                ..
            })
        ));

        cand.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;
        assert!(matches!(
            evaluate_ouroboros_proposal(&cand),
            Ok(OuroborosVerdict {
                decision: OuroborosDecision::AutonomousMergeAdmitted,
                ..
            })
        ));
    }

    #[test]
    fn channel_isolation_self_attestation_and_circuit_breaker_fail_closed() {
        let mut on_main = clean_candidate();
        on_main.channel_name = "main".to_string();
        assert!(matches!(
            evaluate_ouroboros_proposal(&on_main),
            Ok(OuroborosVerdict {
                decision: OuroborosDecision::Rejected { .. },
                ..
            })
        ));

        let mut self_attest = clean_candidate();
        self_attest.candidate_gen = self_attest.trusted_verifier_gen;
        assert!(matches!(
            evaluate_ouroboros_proposal(&self_attest),
            Ok(OuroborosVerdict {
                decision: OuroborosDecision::Rejected { .. },
                ..
            })
        ));

        let mut circuit_open = clean_candidate();
        circuit_open.prior_attempts = MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT;
        assert!(matches!(
            evaluate_ouroboros_proposal(&circuit_open),
            Ok(OuroborosVerdict {
                decision: OuroborosDecision::CircuitOpenEscalation { .. },
                ..
            })
        ));

        assert!(is_constitutional_tcb_path("../escape"));
        assert!(is_constitutional_tcb_path("./workflows/pre-commit.ncl"));
        assert!(!is_constitutional_tcb_path(
            "crates/kiln-projections/src/views.rs"
        ));
    }
}
