//! Pure `#![no_std]` Constitutional Brakes, Previous-Generation Verifier Law, and
//! Cairn-only self-build governance for `OnixResearch/kiln2`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::Blake3Hex64;

pub const OUROBOROS_CONSTITUTION_SCHEMA: &str = "kiln2.ouroboros-constitution.v1";
pub const OUROBOROS_CHANNEL_PREFIX: &str = "ouroboros/";
pub const MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT: u32 = 2;
pub const CAIRN_ONLY_SELF_BUILD_SCHEMA: &str = "kiln2.cairn-only-self-build.v1";
pub const CAIRN_CHANNEL_PREFIX: &str = "ouroboros/cairn-";

pub const CONSTITUTIONAL_TCB_PREFIXES: [&str; 3] = [
    "crates/kiln-conformance/",
    "checks/octet-anti-theater/",
    "verification/vermilion/",
];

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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcbApprovalAttestation {
    #[default]
    None,
    HumanOnly,
    HumanWithBan5NegativeDeny,
}
impl TcbApprovalAttestation {
    pub const fn satisfies_tcb_freeze(self) -> bool {
        matches!(self, Self::HumanWithBan5NegativeDeny)
    }
}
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
    pub const fn is_autonomous_admitted(&self) -> bool {
        matches!(self, Self::AutonomousMergeAdmitted)
    }
}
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
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum OuroborosError {
    #[error("channel_name must not be empty")]
    EmptyChannel,
    #[error("changed_files must list at least one touched path")]
    EmptyChangedFiles,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CairnChangeAuthorization {
    pub change_id: String,
    pub cairn_receipt_hash: Blake3Hex64,
    pub declared_footprint: Vec<String>,
    pub merge_safety_passed: bool,
    pub contracts_verified: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CairnSelfBuildVerdict {
    pub schema: String,
    pub change_id: String,
    pub admitted: bool,
    pub out_of_footprint_paths: Vec<String>,
    pub reasons: Vec<String>,
    pub ouroboros_verdict: OuroborosVerdict,
    pub verdict_digest: Blake3Hex64,
}
fn normalize_rel_path(raw: &str) -> Option<&str> {
    let t = raw.trim();
    if t.is_empty() || t.starts_with('/') || t.contains('\\') || t.split('/').any(|s| s == "..") {
        return None;
    }
    let norm = t.trim_start_matches("./");
    (!norm.is_empty() && !norm.starts_with('/')).then_some(norm)
}
pub fn is_constitutional_tcb_path(raw: &str) -> bool {
    normalize_rel_path(raw).is_none_or(|n| {
        CONSTITUTIONAL_TCB_FILES.contains(&n)
            || CONSTITUTIONAL_TCB_PREFIXES.iter().any(|p| n.starts_with(p))
    })
}
pub fn path_within_cairn_footprint(raw_path: &str, declared_footprint: &[String]) -> bool {
    normalize_rel_path(raw_path).is_some_and(|n| {
        declared_footprint
            .iter()
            .filter_map(|e| normalize_rel_path(e))
            .any(|fp| {
                n == fp
                    || (fp.ends_with('/') && n.starts_with(fp))
                    || (n.starts_with(fp) && n.as_bytes().get(fp.len()) == Some(&b'/'))
            })
    })
}
fn filter_sorted(paths: &[String], pred: impl Fn(&str) -> bool) -> Vec<String> {
    let mut hits: Vec<String> = paths.iter().filter(|p| pred(p)).cloned().collect();
    hits.sort();
    hits.dedup();
    hits
}
fn feed_nul(h: &mut blake3::Hasher, parts: &[&[u8]]) {
    for p in parts {
        h.update(p);
        h.update(b"\0");
    }
}
fn compute_verdict_digest(c: &OuroborosCandidate, d: &OuroborosDecision) -> Blake3Hex64 {
    use OuroborosDecision as D;
    let mut h = blake3::Hasher::new();
    h.update(b"kiln2.ouroboros-constitution.verdict.v1\0");
    let head = [
        c.incident_fingerprint.as_bytes(),
        c.channel_name.as_bytes(),
        c.trusted_verifier_gen.as_bytes(),
        c.candidate_gen.as_bytes(),
    ];
    feed_nul(&mut h, &head);
    match d {
        D::AutonomousMergeAdmitted => {
            h.update(b"admitted");
        }
        D::HumanApprovalRequired { tcb_paths: list } | D::Rejected { reasons: list } => {
            let tag: &[u8] = if matches!(d, D::HumanApprovalRequired { .. }) {
                b"human_required"
            } else {
                b"rejected"
            };
            h.update(tag);
            for s in list {
                h.update(b"\0");
                h.update(s.as_bytes());
            }
        }
        D::CircuitOpenEscalation {
            prior_attempts,
            max_attempts,
        } => {
            h.update(b"circuit_open");
            h.update(&prior_attempts.to_le_bytes());
            h.update(&max_attempts.to_le_bytes());
        }
    }
    Blake3Hex64::hash_bytes(h.finalize().as_bytes())
}
pub fn evaluate_ouroboros_proposal(
    c: &OuroborosCandidate,
) -> Result<OuroborosVerdict, OuroborosError> {
    use OuroborosDecision as D;
    let ch = c.channel_name.trim();
    if ch.is_empty() {
        return Err(OuroborosError::EmptyChannel);
    }
    if c.changed_files.is_empty() {
        return Err(OuroborosError::EmptyChangedFiles);
    }
    let mut rs = Vec::new();
    let ok_ch = ch
        .strip_prefix(OUROBOROS_CHANNEL_PREFIX)
        .is_some_and(|r| !r.trim().is_empty() && r != "main");
    if !ok_ch {
        rs.push(format!(
            "channel `{ch}` must be under `{OUROBOROS_CHANNEL_PREFIX}<slug>`"
        ));
    }
    if c.trusted_verifier_gen == c.candidate_gen {
        rs.push("previous-generation verifier law violated".to_string());
    }
    if !c.differential_parity_passed {
        rs.push("differential shadow parity failed".to_string());
    }
    if !c.rising_tide_promoted {
        rs.push("Rising-Tide promotion mandate failed".to_string());
    }
    let decision = if !rs.is_empty() {
        D::Rejected { reasons: rs }
    } else if c.prior_attempts >= MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT {
        D::CircuitOpenEscalation {
            prior_attempts: c.prior_attempts,
            max_attempts: MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT,
        }
    } else {
        let tcb_paths = filter_sorted(&c.changed_files, is_constitutional_tcb_path);
        if !tcb_paths.is_empty() && !c.tcb_approval.satisfies_tcb_freeze() {
            D::HumanApprovalRequired { tcb_paths }
        } else {
            D::AutonomousMergeAdmitted
        }
    };
    let verdict_digest = compute_verdict_digest(c, &decision);
    Ok(OuroborosVerdict {
        schema: OUROBOROS_CONSTITUTION_SCHEMA.to_string(),
        channel_name: ch.to_string(),
        trusted_verifier_gen: c.trusted_verifier_gen,
        candidate_gen: c.candidate_gen,
        decision,
        verdict_digest,
        non_claims: vec![
            "constitutional verdict does not replace external Ed25519 signature verification".to_string(),
            "autonomous admission does not prove absence of novel logic bugs outside verified invariants".to_string(),
        ],
    })
}
pub fn evaluate_cairn_only_self_build(
    c: &OuroborosCandidate,
    a: &CairnChangeAuthorization,
) -> Result<CairnSelfBuildVerdict, OuroborosError> {
    let ov = evaluate_ouroboros_proposal(c)?;
    let cid = a.change_id.as_str();
    let mut rs = Vec::new();
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if cid.is_empty() || !cid.bytes().all(ok) {
        rs.push(format!("invalid Cairn change_id `{cid}`"));
    }
    let want = format!("{CAIRN_CHANNEL_PREFIX}{cid}");
    let got = c.channel_name.trim();
    if got != want {
        rs.push(format!("channel `{got}` must match `{want}`"));
    }
    let fp = &a.declared_footprint;
    let oof = filter_sorted(&c.changed_files, |p| !path_within_cairn_footprint(p, fp));
    if !oof.is_empty() {
        rs.push(format!(
            "changed files outside Cairn footprint: {}",
            oof.join(", ")
        ));
    }
    if fp.is_empty() {
        rs.push("Cairn declared_footprint must not be empty".to_string());
    }
    if !a.merge_safety_passed {
        rs.push("Cairn merge-safety gate did not pass".to_string());
    }
    if !a.contracts_verified {
        rs.push("Cairn contracts verification did not pass".to_string());
    }
    if !ov.decision.is_autonomous_admitted() {
        rs.push("Ouroboros gate did not admit merge".to_string());
    }
    let admitted = rs.is_empty();
    let mut h = blake3::Hasher::new();
    h.update(b"kiln2.cairn-only-self-build.verdict.v1\0");
    let parts = [
        cid.as_bytes(),
        a.cairn_receipt_hash.as_bytes(),
        ov.verdict_digest.as_bytes(),
    ];
    feed_nul(&mut h, &parts);
    h.update(&[u8::from(admitted)]);
    Ok(CairnSelfBuildVerdict {
        schema: CAIRN_ONLY_SELF_BUILD_SCHEMA.to_string(),
        change_id: cid.to_string(),
        admitted,
        out_of_footprint_paths: oof,
        reasons: rs,
        ouroboros_verdict: ov,
        verdict_digest: Blake3Hex64::hash_bytes(h.finalize().as_bytes()),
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

    fn clean_cairn_pair() -> (OuroborosCandidate, CairnChangeAuthorization) {
        let mut cand = clean_candidate();
        cand.channel_name = "ouroboros/cairn-fix-projection-sort".to_string();
        let auth = CairnChangeAuthorization {
            change_id: "fix-projection-sort".to_string(),
            cairn_receipt_hash: Blake3Hex64::hash_bytes(b"cairn-receipt-1"),
            declared_footprint: vec!["crates/kiln-projections/".to_string()],
            merge_safety_passed: true,
            contracts_verified: true,
        };
        (cand, auth)
    }

    #[test]
    fn cairn_only_self_build_admits_clean_scoped_change_deterministically()
    -> Result<(), OuroborosError> {
        let (cand, auth) = clean_cairn_pair();
        let first = evaluate_cairn_only_self_build(&cand, &auth)?;
        let second = evaluate_cairn_only_self_build(&cand, &auth)?;
        assert_eq!(first, second);
        assert_eq!(first.schema, CAIRN_ONLY_SELF_BUILD_SCHEMA);
        assert_eq!(first.change_id, "fix-projection-sort");
        assert!(first.admitted);
        assert!(first.out_of_footprint_paths.is_empty());
        assert!(first.reasons.is_empty());
        assert!(first.ouroboros_verdict.decision.is_autonomous_admitted());
        Ok(())
    }

    #[test]
    fn cairn_only_self_build_rejects_channel_mismatch_and_invalid_change_id()
    -> Result<(), OuroborosError> {
        let (mut cand, mut auth) = clean_cairn_pair();
        cand.channel_name = "ouroboros/fix-projection-sort".to_string();
        let mismatch = evaluate_cairn_only_self_build(&cand, &auth)?;
        assert!(!mismatch.admitted);
        assert!(!mismatch.reasons.is_empty());

        auth.change_id = "Bad_Slug".to_string();
        cand.channel_name = "ouroboros/cairn-Bad_Slug".to_string();
        let bad_id = evaluate_cairn_only_self_build(&cand, &auth)?;
        assert!(!bad_id.admitted);
        Ok(())
    }

    #[test]
    fn cairn_footprint_blocks_out_of_scope_edits_and_path_traversal() -> Result<(), OuroborosError>
    {
        let fp = vec![
            "crates/kiln-projections".to_string(),
            "../evil".to_string(),
            "/abs".to_string(),
            "bad\\slash".to_string(),
        ];
        assert!(path_within_cairn_footprint(
            "./crates/kiln-projections/src/views.rs",
            &fp
        ));
        assert!(path_within_cairn_footprint("crates/kiln-projections", &fp));
        assert!(!path_within_cairn_footprint(
            "crates/kiln-projections-evil/src/views.rs",
            &fp
        ));
        assert!(!path_within_cairn_footprint(
            "crates/kiln-projections/../kiln-domain/src/lib.rs",
            &fp
        ));
        assert!(!path_within_cairn_footprint("/etc/passwd", &fp));
        assert!(!path_within_cairn_footprint(
            "crates\\kiln-projections\\src\\views.rs",
            &fp
        ));
        assert!(!path_within_cairn_footprint("", &fp));

        let (mut cand, mut auth) = clean_cairn_pair();
        cand.changed_files = vec![
            "crates/kiln-projections/src/views.rs".to_string(),
            "crates/kiln-cli/src/main.rs".to_string(),
            "crates/kiln-cli/src/main.rs".to_string(),
        ];
        let oos = evaluate_cairn_only_self_build(&cand, &auth)?;
        assert!(!oos.admitted);
        assert_eq!(
            oos.out_of_footprint_paths,
            vec!["crates/kiln-cli/src/main.rs".to_string()]
        );

        auth.declared_footprint.clear();
        let empty_fp = evaluate_cairn_only_self_build(&cand, &auth)?;
        assert!(!empty_fp.admitted);
        assert_eq!(empty_fp.out_of_footprint_paths.len(), 2);
        Ok(())
    }

    #[test]
    fn cairn_only_self_build_enforces_merge_safety_contracts_and_tcb_freeze()
    -> Result<(), OuroborosError> {
        let (cand, mut auth) = clean_cairn_pair();
        auth.merge_safety_passed = false;
        assert!(!evaluate_cairn_only_self_build(&cand, &auth)?.admitted);

        let (cand2, mut auth2) = clean_cairn_pair();
        auth2.contracts_verified = false;
        assert!(!evaluate_cairn_only_self_build(&cand2, &auth2)?.admitted);

        let (mut tcb_cand, mut tcb_auth) = clean_cairn_pair();
        tcb_cand.changed_files = vec!["deny.toml".to_string()];
        tcb_auth.declared_footprint = vec!["deny.toml".to_string()];
        let tcb = evaluate_cairn_only_self_build(&tcb_cand, &tcb_auth)?;
        assert!(!tcb.admitted);
        assert!(tcb.out_of_footprint_paths.is_empty());
        assert!(matches!(
            tcb.ouroboros_verdict.decision,
            OuroborosDecision::HumanApprovalRequired { .. }
        ));
        Ok(())
    }
}
