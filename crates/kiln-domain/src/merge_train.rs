//! Pure `#![no_std]` fail-closed Vein / Octet / Kamacite & Ban 5 merge-train admission gate.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::Blake3Hex64;

pub const STRICT_LEAN_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];
pub const PROOF_CERT_TRIGGER_FILES: [&str; 2] = ["EquivCerts.lean", "RustNickelEquivCerts.lean"];
pub const SECURITY_GATE_FILES: [&str; 5] = [
    "capabilities.rs",
    "merge_train.rs",
    "drain.rs",
    "claims.rs",
    "admission.rs",
];
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VeinDriftFinding {
    pub symbol: String,
    pub strictly_weaker: bool,
    pub has_concrete_witness: bool,
}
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
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeDenyReceipt {
    pub target_file: String,
    pub test_name: String,
    pub rejected_as_expected: bool,
    pub receipt_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainEntry {
    pub change_id: String,
    pub repo: String,
    pub head_digest: Blake3Hex64,
    pub priority: u8,
}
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
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeGateVerdict {
    pub change_id: String,
    pub admitted: bool,
    pub reasons: Vec<String>,
    pub gate_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum MergeTrainError {
    #[error("change_id and repo must be non-empty")]
    EmptyIdentity,
}
fn matches_basename(path: &str, allowed: &[&str]) -> bool {
    allowed.contains(&path.rsplit('/').next().unwrap_or(path))
}
fn check_proof_receipts(input: &MergeTrainInput, reasons: &mut Vec<String>) {
    let allowed: BTreeSet<&str> = STRICT_LEAN_AXIOMS.into_iter().collect();
    for ch in input
        .changed_files
        .iter()
        .filter(|c| matches_basename(c, &PROOF_CERT_TRIGGER_FILES))
    {
        match input.proof_receipts.iter().find(|r| r.cert_file == *ch) {
            None => reasons.push(format!(
                "missing Kamacite proof receipt for touched Lean cert {ch}"
            )),
            Some(r) => {
                if !r.passed || !r.axiom_audit_passed || r.verified_theorem_count == 0 {
                    reasons.push(format!("proof receipt failed verification for {ch}"));
                }
                if let Some(ax) = r.used_axioms.iter().find(|a| !allowed.contains(a.as_str())) {
                    reasons.push(format!(
                        "unapproved Lean axiom '{ax}' in proof receipt for {ch}"
                    ));
                }
            }
        }
    }
}
fn check_ban5_receipts(input: &MergeTrainInput, reasons: &mut Vec<String>) {
    for ch in input
        .changed_files
        .iter()
        .filter(|c| matches_basename(c, &SECURITY_GATE_FILES))
    {
        if !input
            .negative_deny_receipts
            .iter()
            .any(|r| r.target_file == *ch && r.rejected_as_expected)
        {
            reasons.push(format!(
                "Ban 5: missing passing negative-DENY receipt for security-gate file {ch}"
            ));
        }
    }
}
pub fn evaluate_merge_gate(input: &MergeTrainInput) -> Result<MergeGateVerdict, MergeTrainError> {
    if input.entry.change_id.trim().is_empty() || input.entry.repo.trim().is_empty() {
        return Err(MergeTrainError::EmptyIdentity);
    }
    let mut reasons = Vec::new();
    if !input.octet_seams_passed {
        reasons.push("octet seams scan did not pass".into());
    }
    for f in &input.drift_findings {
        if f.strictly_weaker || f.has_concrete_witness {
            reasons.push(format!(
                "weaker semantic drift or concrete witness on {}",
                f.symbol
            ));
        }
    }
    check_proof_receipts(input, &mut reasons);
    check_ban5_receipts(input, &mut reasons);
    let admitted = reasons.is_empty();
    let mut h = blake3::Hasher::new();
    for part in [
        b"kiln2.merge-train.vein-gate.v1".as_slice(),
        input.entry.repo.as_bytes(),
        input.entry.change_id.as_bytes(),
    ] {
        h.update(part);
        h.update(b"\0");
    }
    h.update(input.entry.head_digest.as_bytes());
    h.update(&[u8::from(admitted)]);
    for reason in &reasons {
        h.update(b"\0");
        h.update(reason.as_bytes());
    }
    Ok(MergeGateVerdict {
        change_id: input.entry.change_id.clone(),
        admitted,
        reasons,
        gate_digest: Blake3Hex64::hash_bytes(h.finalize().as_bytes()),
    })
}
