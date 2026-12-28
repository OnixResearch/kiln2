//! Pure `#![no_std]` fail-closed Vein / Octet / Kamacite & Ban 5 merge-train admission gate.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::Blake3Hex64;

/// The strict 3 standard Lean 4 axioms permitted for proof-carrying merge admission.
pub const STRICT_LEAN_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];

/// Lean proof certificate filenames requiring a chained Kamacite + `compiler-lab` receipt.
pub const PROOF_CERT_TRIGGER_FILES: [&str; 2] = ["EquivCerts.lean", "RustNickelEquivCerts.lean"];

/// Security-gate path basenames requiring a Ban 5 production-entrypoint negative-DENY receipt.
pub const SECURITY_GATE_FILES: [&str; 5] = [
    "capabilities.rs",
    "merge_train.rs",
    "drain.rs",
    "claims.rs",
    "admission.rs",
];

/// One semantic drift finding from `cargo-octet seams --fail-on-weaker-drift`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VeinDriftFinding {
    pub symbol: String,
    pub strictly_weaker: bool,
    pub has_concrete_witness: bool,
}

/// Chained Kamacite + `compiler-lab` receipt attesting a Lean equivalence certificate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofCertReceipt {
    pub cert_file: String,
    pub cert_blake3: Blake3Hex64,
    pub audit_blake3: Blake3Hex64,
    pub passed: bool,
    pub axiom_audit_passed: bool,
    pub verified_theorem_count: u32,
    pub used_axioms: Vec<String>,
}

/// Ban 5 production-entrypoint negative-DENY test receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeDenyReceipt {
    pub target_file: String,
    pub test_name: String,
    pub rejected_as_expected: bool,
    pub receipt_digest: Blake3Hex64,
}

/// One queued merge-train candidate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainEntry {
    pub change_id: String,
    pub repo: String,
    pub head_digest: Blake3Hex64,
    pub priority: u8,
}

/// Complete fail-closed input to [`evaluate_merge_gate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainInput {
    pub entry: MergeTrainEntry,
    pub changed_files: Vec<String>,
    pub octet_seams_passed: bool,
    pub drift_findings: Vec<VeinDriftFinding>,
    pub proof_receipts: Vec<ProofCertReceipt>,
    pub negative_deny_receipts: Vec<NegativeDenyReceipt>,
}

/// Deterministic merge-train verdict with content-addressed `gate_digest`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeGateVerdict {
    pub change_id: String,
    pub admitted: bool,
    pub reasons: Vec<String>,
    pub gate_digest: Blake3Hex64,
}

/// Typed fail-closed error for malformed merge-train gate inputs.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum MergeTrainError {
    #[error("change_id and repo must be non-empty")]
    EmptyIdentity,
}

fn matches_basename(path: &str, allowed: &[&str]) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    allowed.contains(&base)
}

fn check_proof_receipts(input: &MergeTrainInput, reasons: &mut Vec<String>) {
    let allowed_axioms: BTreeSet<&str> = STRICT_LEAN_AXIOMS.into_iter().collect();
    for changed in &input.changed_files {
        if !matches_basename(changed, &PROOF_CERT_TRIGGER_FILES) {
            continue;
        }
        let receipt = input
            .proof_receipts
            .iter()
            .find(|r| r.cert_file == *changed);
        match receipt {
            None => reasons.push(alloc::format!(
                "missing Kamacite proof receipt for touched Lean cert {changed}"
            )),
            Some(r) => {
                if !r.passed || !r.axiom_audit_passed || r.verified_theorem_count == 0 {
                    reasons.push(alloc::format!(
                        "proof receipt failed verification for {changed}"
                    ));
                }
                if let Some(ax) = r
                    .used_axioms
                    .iter()
                    .find(|a| !allowed_axioms.contains(a.as_str()))
                {
                    reasons.push(alloc::format!(
                        "unapproved Lean axiom '{ax}' in proof receipt for {changed}"
                    ));
                }
            }
        }
    }
}

fn check_ban5_receipts(input: &MergeTrainInput, reasons: &mut Vec<String>) {
    for changed in &input.changed_files {
        if !matches_basename(changed, &SECURITY_GATE_FILES) {
            continue;
        }
        let has_passing_deny = input
            .negative_deny_receipts
            .iter()
            .any(|r| r.target_file == *changed && r.rejected_as_expected);
        if !has_passing_deny {
            reasons.push(alloc::format!(
                "Ban 5: missing passing negative-DENY receipt for security-gate file {changed}"
            ));
        }
    }
}

/// Evaluate all fail-closed Vein / Octet / Kamacite / Ban 5 merge-train admission invariants.
pub fn evaluate_merge_gate(input: &MergeTrainInput) -> Result<MergeGateVerdict, MergeTrainError> {
    if input.entry.change_id.trim().is_empty() || input.entry.repo.trim().is_empty() {
        return Err(MergeTrainError::EmptyIdentity);
    }

    let mut reasons = Vec::new();
    if !input.octet_seams_passed {
        reasons.push("octet seams scan did not pass".to_string());
    }
    for finding in &input.drift_findings {
        if finding.strictly_weaker || finding.has_concrete_witness {
            reasons.push(alloc::format!(
                "weaker semantic drift or concrete witness on {}",
                finding.symbol
            ));
        }
    }
    check_proof_receipts(input, &mut reasons);
    check_ban5_receipts(input, &mut reasons);

    let admitted = reasons.is_empty();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.merge-train.vein-gate.v1\0");
    hasher.update(input.entry.repo.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.entry.change_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.entry.head_digest.as_bytes());
    hasher.update(&[u8::from(admitted)]);
    for reason in &reasons {
        hasher.update(b"\0");
        hasher.update(reason.as_bytes());
    }
    let gate_digest = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());

    Ok(MergeGateVerdict {
        change_id: input.entry.change_id.clone(),
        admitted,
        reasons,
        gate_digest,
    })
}
