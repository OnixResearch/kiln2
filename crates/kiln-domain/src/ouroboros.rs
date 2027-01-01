//! Pure `#![no_std]` Constitutional Brakes, Previous-Generation Verifier Law, Cairn-only
//! self-build governance, and zero-CVE `#![no_std]` evidence-receipt port boundary.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::capabilities::{Blake3Hex64, domain_hash_parts, update_nul_parts, update_nul_strs};
use crate::{def_fns, dto, err_enum, mk, serde_enum};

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
dto! {
    pub struct EvidenceReceipt {
        pub schema: String,
        #[serde(skip_serializing_if = "Option::is_none")] pub parent_digest: Option<Blake3Hex64>,
        pub subject_digest: Blake3Hex64, pub receipt_digest: Blake3Hex64,
        pub rising_tide_verified: bool, pub non_claims: Vec<String>,
    }
    pub struct OuroborosCandidate {
        pub incident_fingerprint: Blake3Hex64, pub channel_name: String,
        pub trusted_verifier_gen: Blake3Hex64, pub candidate_gen: Blake3Hex64,
        pub changed_files: Vec<String>, pub prior_attempts: u32,
        pub differential_parity_passed: bool, pub rising_tide_promoted: bool,
        pub tcb_approval: TcbApprovalAttestation,
    }
    pub struct OuroborosVerdict {
        pub schema: String, pub channel_name: String, pub trusted_verifier_gen: Blake3Hex64,
        pub candidate_gen: Blake3Hex64, pub decision: OuroborosDecision,
        pub verdict_digest: Blake3Hex64, pub non_claims: Vec<String>,
    }
    pub struct CairnChangeAuthorization {
        pub change_id: String, pub cairn_receipt_hash: Blake3Hex64,
        pub declared_footprint: Vec<String>, pub merge_safety_passed: bool, pub contracts_verified: bool,
    }
    pub struct CairnSelfBuildVerdict {
        pub schema: String, pub change_id: String, pub admitted: bool,
        pub out_of_footprint_paths: Vec<String>, pub reasons: Vec<String>,
        pub ouroboros_verdict: OuroborosVerdict, pub verdict_digest: Blake3Hex64,
    }
    pub struct DifferentialOracleReceipt {
        pub oracle_suite_id: String, pub seeds_executed: u32, pub ops_verified: u64,
        pub multiraft_dst_passed: bool, pub replay_turns_verified: u64, pub receipt_digest: Blake3Hex64,
    }
}
err_enum! {
    pub enum EvidenceReceiptError {
        #[error("evidence receipt field '{0}' is invalid or empty")] InvalidField(&'static str),
        #[error("evidence receipt requires non-empty non_claims")] EmptyNonClaims,
        #[error("evidence receipt digest mismatch")] DigestMismatch,
        #[error("evidence receipt lineage broken at link {index}")] BrokenLineage { index: usize },
        #[error("Rising-Tide provenance verification failed")] RisingTideDenied,
    }
}
err_enum! {
    pub enum OuroborosError {
        #[error("channel_name must not be empty")] EmptyChannel,
        #[error("changed_files must list at least one touched path")] EmptyChangedFiles,
        #[error("invalid differential oracle receipt: {0}")] InvalidOracleReceipt(&'static str),
    }
}
// r[impl kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation]
/// Zero-CVE `#![no_std]` evidence-receipt port (`molten-evidence-proof-core` ban-gated on `RUSTSEC-2026-0620`).
pub trait EvidenceReceiptPort {
    fn attest_receipt(
        &self,
        schema: &str,
        parent: Option<Blake3Hex64>,
        subject: Blake3Hex64,
        rising_tide: bool,
        non_claims: &[String],
    ) -> Result<EvidenceReceipt, EvidenceReceiptError>;
    fn verify_receipt(&self, receipt: &EvidenceReceipt) -> Result<(), EvidenceReceiptError>;
    fn verify_lineage(
        &self,
        chain: &[EvidenceReceipt],
    ) -> Result<Blake3Hex64, EvidenceReceiptError> {
        let first = chain
            .first()
            .ok_or(EvidenceReceiptError::InvalidField("chain"))?;
        let (mut prev, mut head) = (first.parent_digest, first.receipt_digest);
        for (index, link) in chain.iter().enumerate() {
            self.verify_receipt(link)?;
            if link.parent_digest != prev {
                return Err(EvidenceReceiptError::BrokenLineage { index });
            }
            (prev, head) = (Some(link.receipt_digest), link.receipt_digest);
        }
        Ok(head)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Blake3EvidenceReceiptPort;
fn receipt_digest_of(
    schema: &str,
    parent: Option<Blake3Hex64>,
    subject: Blake3Hex64,
    rt: bool,
    non_claims: &[String],
) -> Result<Blake3Hex64, EvidenceReceiptError> {
    if schema.trim().is_empty() {
        return Err(EvidenceReceiptError::InvalidField("schema"));
    }
    if non_claims.is_empty() || non_claims.iter().any(|c| c.trim().is_empty()) {
        return Err(EvidenceReceiptError::EmptyNonClaims);
    }
    if !rt {
        return Err(EvidenceReceiptError::RisingTideDenied);
    }
    let mut h = blake3::Hasher::new();
    let p_bytes: &[u8] = parent.as_ref().map_or(&[], |p| p.as_bytes().as_slice());
    let rt_byte = [u8::from(rt)];
    update_nul_parts(
        &mut h,
        &[
            b"kiln2.evidence-receipt-port.v1",
            schema.as_bytes(),
            p_bytes,
            subject.as_bytes(),
            &rt_byte,
        ],
    );
    for nc in non_claims {
        update_nul_parts(&mut h, &[nc.as_bytes()]);
    }
    Ok(Blake3Hex64::hash_bytes(h.finalize().as_bytes()))
}
impl EvidenceReceiptPort for Blake3EvidenceReceiptPort {
    fn attest_receipt(
        &self,
        schema: &str,
        parent_digest: Option<Blake3Hex64>,
        subject_digest: Blake3Hex64,
        rising_tide_verified: bool,
        non_claims: &[String],
    ) -> Result<EvidenceReceipt, EvidenceReceiptError> {
        let receipt_digest = receipt_digest_of(
            schema,
            parent_digest,
            subject_digest,
            rising_tide_verified,
            non_claims,
        )?;
        Ok(mk! { EvidenceReceipt {
            schema: schema.into(), parent_digest, subject_digest, receipt_digest,
            rising_tide_verified, non_claims: non_claims.to_vec(),
        } })
    }
    fn verify_receipt(&self, r: &EvidenceReceipt) -> Result<(), EvidenceReceiptError> {
        let exp = receipt_digest_of(
            &r.schema,
            r.parent_digest,
            r.subject_digest,
            r.rising_tide_verified,
            &r.non_claims,
        )?;
        (r.receipt_digest == exp)
            .then_some(())
            .ok_or(EvidenceReceiptError::DigestMismatch)
    }
}
serde_enum! {
    #[derive(Default)]
    pub enum TcbApprovalAttestation { #[default] None, HumanOnly, HumanWithBan5NegativeDeny }
}
impl TcbApprovalAttestation {
    pub const fn satisfies_tcb_freeze(self) -> bool {
        matches!(self, Self::HumanWithBan5NegativeDeny)
    }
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
impl OuroborosVerdict {
    pub fn to_evidence_receipt(
        &self,
        p: &impl EvidenceReceiptPort,
        parent: Option<Blake3Hex64>,
    ) -> Result<EvidenceReceipt, EvidenceReceiptError> {
        p.attest_receipt(
            &self.schema,
            parent,
            self.verdict_digest,
            self.decision.is_autonomous_admitted(),
            &self.non_claims,
        )
    }
}
impl CairnSelfBuildVerdict {
    pub fn to_evidence_receipt(
        &self,
        p: &impl EvidenceReceiptPort,
        parent: Option<Blake3Hex64>,
    ) -> Result<EvidenceReceipt, EvidenceReceiptError> {
        let ok = self.admitted && self.ouroboros_verdict.decision.is_autonomous_admitted();
        p.attest_receipt(
            &self.schema,
            parent,
            self.verdict_digest,
            ok,
            &self.ouroboros_verdict.non_claims,
        )
    }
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
pub(crate) fn filter_sorted(paths: &[String], pred: impl Fn(&str) -> bool) -> Vec<String> {
    let mut hits: Vec<String> = paths.iter().filter(|p| pred(p)).cloned().collect();
    hits.sort();
    hits.dedup();
    hits
}
fn compute_verdict_digest(c: &OuroborosCandidate, d: &OuroborosDecision) -> Blake3Hex64 {
    use OuroborosDecision as D;
    let mut h = blake3::Hasher::new();
    update_nul_parts(
        &mut h,
        &[
            b"kiln2.ouroboros-constitution.verdict.v1",
            c.incident_fingerprint.as_bytes(),
            c.channel_name.as_bytes(),
            c.trusted_verifier_gen.as_bytes(),
            c.candidate_gen.as_bytes(),
        ],
    );
    match d {
        D::AutonomousMergeAdmitted => {
            h.update(b"admitted");
        }
        D::HumanApprovalRequired { tcb_paths: list } | D::Rejected { reasons: list } => {
            h.update(if matches!(d, D::HumanApprovalRequired { .. }) {
                b"human_required".as_slice()
            } else {
                b"rejected".as_slice()
            });
            update_nul_strs(&mut h, list.iter().map(String::as_str));
        }
        D::CircuitOpenEscalation {
            prior_attempts: prior,
            max_attempts: max,
        } => {
            h.update(b"circuit_open");
            h.update(&prior.to_le_bytes());
            h.update(&max.to_le_bytes());
        }
    }
    Blake3Hex64::hash_bytes(h.finalize().as_bytes())
}
fn push_if(rs: &mut Vec<String>, bad: bool, msg: &str) {
    if bad {
        rs.push(msg.into());
    }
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
    for (bad, msg) in [
        (
            c.trusted_verifier_gen == c.candidate_gen,
            "previous-generation verifier law violated",
        ),
        (
            !c.differential_parity_passed,
            "differential shadow parity failed",
        ),
        (
            !c.rising_tide_promoted,
            "Rising-Tide promotion mandate failed",
        ),
    ] {
        push_if(&mut rs, bad, msg);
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
    let non_claims = vec![
        "constitutional verdict does not replace external Ed25519 signature verification".into(),
        "autonomous admission does not prove absence of novel logic bugs outside verified invariants".into(),
    ];
    Ok(mk! { OuroborosVerdict {
        schema: OUROBOROS_CONSTITUTION_SCHEMA.into(), channel_name: ch.into(),
        trusted_verifier_gen: c.trusted_verifier_gen, candidate_gen: c.candidate_gen,
        decision, verdict_digest, non_claims,
    } })
}
pub fn evaluate_cairn_only_self_build(
    c: &OuroborosCandidate,
    a: &CairnChangeAuthorization,
) -> Result<CairnSelfBuildVerdict, OuroborosError> {
    let ouroboros_verdict = evaluate_ouroboros_proposal(c)?;
    let cid = a.change_id.as_str();
    let mut reasons = Vec::new();
    let ok_id = !cid.is_empty()
        && cid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok_id {
        reasons.push(format!("invalid Cairn change_id `{cid}`"));
    }
    let want = format!("{CAIRN_CHANNEL_PREFIX}{cid}");
    let got = c.channel_name.trim();
    if got != want {
        reasons.push(format!("channel `{got}` must match `{want}`"));
    }
    let out_of_footprint_paths = filter_sorted(&c.changed_files, |p| {
        !path_within_cairn_footprint(p, &a.declared_footprint)
    });
    if !out_of_footprint_paths.is_empty() {
        reasons.push(format!(
            "changed files outside Cairn footprint: {}",
            out_of_footprint_paths.join(", ")
        ));
    }
    for (bad, msg) in [
        (
            a.declared_footprint.is_empty(),
            "Cairn declared_footprint must not be empty",
        ),
        (
            !a.merge_safety_passed,
            "Cairn merge-safety gate did not pass",
        ),
        (
            !a.contracts_verified,
            "Cairn contracts verification did not pass",
        ),
        (
            !ouroboros_verdict.decision.is_autonomous_admitted(),
            "Ouroboros gate did not admit merge",
        ),
    ] {
        push_if(&mut reasons, bad, msg);
    }
    let admitted = reasons.is_empty();
    let verdict_digest = Blake3Hex64::hash_bytes(&domain_hash_parts(&[
        b"kiln2.cairn-only-self-build.verdict.v1\0",
        cid.as_bytes(),
        b"\0",
        a.cairn_receipt_hash.as_bytes(),
        b"\0",
        ouroboros_verdict.verdict_digest.as_bytes(),
        b"\0",
        &[u8::from(admitted)],
    ]));
    Ok(mk! { CairnSelfBuildVerdict {
        schema: CAIRN_ONLY_SELF_BUILD_SCHEMA.into(), change_id: cid.into(), admitted,
        out_of_footprint_paths, reasons, ouroboros_verdict, verdict_digest,
    } })
}
def_fns! {
    fn oracle_digest(s: &str, seeds: u32, ops: u64, dst: bool, turns: u64) -> Blake3Hex64 { Blake3Hex64::hash_bytes(&domain_hash_parts(&[b"kiln2.differential-oracle-receipt.v1\0", s.as_bytes(), b"\0", &seeds.to_le_bytes(), &ops.to_le_bytes(), &[u8::from(dst)], &turns.to_le_bytes()])) }
    impl DifferentialOracleReceipt { #[must_use] pub fn seal(oracle_suite_id: impl Into<String>, seeds_executed: u32, ops_verified: u64, multiraft_dst_passed: bool, replay_turns_verified: u64) -> Self { let oracle_suite_id = oracle_suite_id.into(); let receipt_digest = oracle_digest(&oracle_suite_id, seeds_executed, ops_verified, multiraft_dst_passed, replay_turns_verified); mk! { Self { oracle_suite_id, seeds_executed, ops_verified, multiraft_dst_passed, replay_turns_verified, receipt_digest } } } }
    pub fn verify_differential_oracle_receipt(r: &DifferentialOracleReceipt) -> Result<(), OuroborosError> {
        for (bad, f) in [(r.oracle_suite_id.trim().is_empty(), "oracle_suite_id"), (r.seeds_executed < 5, "seeds_executed"), (r.ops_verified < 500, "ops_verified"), (!r.multiraft_dst_passed, "multiraft_dst_passed"), (r.receipt_digest != oracle_digest(&r.oracle_suite_id, r.seeds_executed, r.ops_verified, r.multiraft_dst_passed, r.replay_turns_verified), "receipt_digest")] { if bad { return Err(OuroborosError::InvalidOracleReceipt(f)); } }
        Ok(())
    }
    pub fn evaluate_ouroboros_proposal_with_oracle(candidate: &OuroborosCandidate, oracle: &DifferentialOracleReceipt) -> Result<OuroborosVerdict, OuroborosError> {
        verify_differential_oracle_receipt(oracle)?;
        evaluate_ouroboros_proposal(candidate)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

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
    fn negative_deny_wave6_tcb_files_and_evidence_receipt_port_fail_closed()
    -> Result<(), EvidenceReceiptError> {
        for tcb_file in [
            "crates/kiln-domain/src/capabilities.rs",
            "crates/kiln-domain/src/claims.rs",
            "crates/kiln-domain/src/authority.rs",
            "crates/kiln-domain/src/ouroboros.rs",
            "crates/kiln-domain/src/rsi.rs",
        ] {
            let mut cand = clean_candidate();
            cand.changed_files = vec![tcb_file.to_string()];
            for bad_attestation in [
                TcbApprovalAttestation::None,
                TcbApprovalAttestation::HumanOnly,
            ] {
                cand.tcb_approval = bad_attestation;
                assert!(matches!(
                    evaluate_ouroboros_proposal(&cand),
                    Ok(OuroborosVerdict {
                        decision: OuroborosDecision::HumanApprovalRequired { .. },
                        ..
                    })
                ));
            }
            cand.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;
            assert!(matches!(
                evaluate_ouroboros_proposal(&cand),
                Ok(OuroborosVerdict {
                    decision: OuroborosDecision::AutonomousMergeAdmitted,
                    ..
                })
            ));
        }

        let port = Blake3EvidenceReceiptPort;
        let Ok(verdict) = evaluate_ouroboros_proposal(&clean_candidate()) else {
            return Err(EvidenceReceiptError::InvalidField("verdict"));
        };
        let r1 = verdict.to_evidence_receipt(&port, None)?;
        let r2 = port.attest_receipt(
            CAIRN_ONLY_SELF_BUILD_SCHEMA,
            Some(r1.receipt_digest),
            Blake3Hex64::hash_bytes(b"child-subject"),
            true,
            &verdict.non_claims,
        )?;
        assert_eq!(
            port.verify_lineage(&[r1.clone(), r2.clone()])?,
            r2.receipt_digest
        );

        let mut tampered = r2.clone();
        tampered.subject_digest = Blake3Hex64::hash_bytes(b"tampered-subject");
        assert_eq!(
            port.verify_receipt(&tampered),
            Err(EvidenceReceiptError::DigestMismatch)
        );

        let broken_child = port.attest_receipt(
            CAIRN_ONLY_SELF_BUILD_SCHEMA,
            Some(Blake3Hex64::hash_bytes(b"wrong-parent")),
            Blake3Hex64::hash_bytes(b"child-subject"),
            true,
            &verdict.non_claims,
        )?;
        assert_eq!(
            port.verify_lineage(&[r1, broken_child]),
            Err(EvidenceReceiptError::BrokenLineage { index: 1 })
        );

        assert_eq!(
            port.attest_receipt(
                OUROBOROS_CONSTITUTION_SCHEMA,
                None,
                verdict.verdict_digest,
                true,
                &[]
            ),
            Err(EvidenceReceiptError::EmptyNonClaims)
        );
        assert_eq!(
            port.attest_receipt(
                OUROBOROS_CONSTITUTION_SCHEMA,
                None,
                verdict.verdict_digest,
                false,
                &verdict.non_claims,
            ),
            Err(EvidenceReceiptError::RisingTideDenied)
        );
        Ok(())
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

    #[test]
    fn ouroboros_proposal_with_oracle_admits_sealed_and_rejects_forged()
    -> Result<(), OuroborosError> {
        let cand = clean_candidate();
        let valid =
            DifferentialOracleReceipt::seal("kiln2.raft-dst-and-diff-oracle.v1", 5, 600, true, 42);
        let verdict = evaluate_ouroboros_proposal_with_oracle(&cand, &valid)?;
        assert!(verdict.decision.is_autonomous_admitted());

        let mut forged = valid;
        forged.receipt_digest = Blake3Hex64::hash_bytes(b"forged-oracle-receipt");
        assert_eq!(
            evaluate_ouroboros_proposal_with_oracle(&cand, &forged),
            Err(OuroborosError::InvalidOracleReceipt("receipt_digest"))
        );
        Ok(())
    }
}
