//! Pure `#![no_std]` fail-closed Vein / Octet / Kamacite, Ban 5, and proof-carrying merge-train gate.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use molten_preserves_core::model::PackedValue;
use molten_preserves_core::writer::encode_canonical;
use revocation_view_core::RevocationSnapshot;

use crate::authority::{RevocationGuardError, RevocationPolicyGuard};
use crate::bao_cas::{
    BAO_CHUNK_BYTES, BaoCasError, BaoLeasePin, MAX_ASPEN_LEASE_TTL_SECS, MAX_BAO_ARTIFACT_BYTES,
    verify_ed25519_attested,
};
use crate::capabilities::{
    Blake3Hex64, CapabilityError, PinnedTrustRoot, StorePath, domain_hash_parts, update_nul_parts,
    update_nul_strs,
};
use crate::ouroboros::{TcbApprovalAttestation, filter_sorted, is_constitutional_tcb_path};
use crate::preserves::{int_u64, rec, text};
use crate::{dto, err_enum, mk, plain_struct};

pub const STRICT_LEAN_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];
pub const PROOF_CERT_TRIGGER_FILES: [&str; 2] = ["EquivCerts.lean", "RustNickelEquivCerts.lean"];
pub const SECURITY_GATE_FILES: [&str; 5] = [
    "capabilities.rs",
    "merge_train.rs",
    "drain.rs",
    "claims.rs",
    "admission.rs",
];
pub const PROOF_ATTEST_BUNDLE_SCHEMA: &str = "kiln2.merge-train-proof-attest.v1";
pub const SHORT_CIRCUIT_PLAN_SCHEMA: &str = "kiln2.merge-train-short-circuit.v1";
pub const NON_BYPASSABLE_CHECKS: [&str; 4] = [
    "ban5-negative-deny",
    "vermilion-lean-axioms",
    "octet-seams",
    "tcb-freeze",
];
const SHORT_CIRCUIT_NON_CLAIMS: [&str; 2] = [
    "16 KiB Bao + Ed25519 proof bundles never bypass Ban 5 negative-DENY, STRICT_LEAN_AXIOMS, or octet_seams_passed",
    "speculative merge-train short-circuiting does not substitute for fresh multi-host physical qualification",
];

dto! {
    pub struct VeinDriftFinding { pub symbol: String, pub strictly_weaker: bool, pub has_concrete_witness: bool }
    pub struct ProofCertReceipt {
        pub cert_file: String, pub cert_blake3: Blake3Hex64, pub audit_blake3: Blake3Hex64,
        pub passed: bool, pub axiom_audit_passed: bool, pub verified_theorem_count: u32,
        pub used_axioms: Vec<String>,
    }
    pub struct NegativeDenyReceipt {
        pub target_file: String, pub test_name: String, pub rejected_as_expected: bool,
        pub receipt_digest: Blake3Hex64,
    }
    pub struct MergeTrainEntry { pub change_id: String, pub repo: String, pub head_digest: Blake3Hex64, pub priority: u8 }
    pub struct MergeTrainInput {
        pub entry: MergeTrainEntry, pub changed_files: Vec<String>, pub octet_seams_passed: bool,
        pub drift_findings: Vec<VeinDriftFinding>, pub proof_receipts: Vec<ProofCertReceipt>,
        pub negative_deny_receipts: Vec<NegativeDenyReceipt>,
    }
    pub struct MergeGateVerdict {
        pub change_id: String, pub admitted: bool, pub reasons: Vec<String>, pub gate_digest: Blake3Hex64,
    }
    pub struct SubtreeTarget { pub crate_or_check: String, pub subtree_digest: Blake3Hex64 }
    pub struct ProofAttestBundle {
        pub schema: String, pub crate_or_check: String, pub subtree_digest: Blake3Hex64,
        pub bao_root: Blake3Hex64, pub chunk_bytes: u64, pub total_bytes: u64,
        pub mantle_store_path: StorePath, pub aspen_lease_ttl_secs: u64,
        pub signer_key_id: String, pub signature_hex: String, pub non_claims: Vec<String>,
    }
    pub struct ShortCircuitPlan {
        pub schema: String, pub change_id: String, pub merge_verdict: MergeGateVerdict,
        pub short_circuited: Vec<String>, pub must_execute: Vec<String>,
        pub bundle_receipts: Vec<Blake3Hex64>, pub plan_digest: Blake3Hex64,
        pub non_claims: Vec<String>,
    }
}
plain_struct! {
    #[derive(Clone, Copy, Debug)]
    pub struct ShortCircuitRequest<'a> {
        pub merge_input: &'a MergeTrainInput, pub tcb_approval: TcbApprovalAttestation,
        pub required_targets: &'a [SubtreeTarget], pub bundles: &'a [ProofAttestBundle],
        pub trust_root: &'a PinnedTrustRoot, pub rev_guard: &'a RevocationPolicyGuard,
        pub rev_snap: &'a RevocationSnapshot, pub now_ms: u64,
    }
}
err_enum! {
    pub enum MergeTrainError { #[error("change_id and repo must be non-empty")] EmptyIdentity }
}
err_enum! {
    pub enum ShortCircuitDenial {
        #[error("merge-train proof field '{0}' is invalid or empty")] InvalidField(&'static str),
        #[error("synthetic repeated-byte placeholder digest forbidden in '{0}'")] PlaceholderDigest(&'static str),
        #[error("subtree digest mismatch for '{target}'")] SubtreeDigestMismatch { target: String },
        #[error("Bao chunk geometry rejected: {0}")] InvalidBaoGeometry(String),
        #[error("mantle_store_path must use canonical /mantle/store/ prefix")] NonMantleStorePath,
        #[error("aspen_lease_ttl_secs ({ttl_secs}) must be in 1..={MAX_ASPEN_LEASE_TTL_SECS}")] InvalidLeaseTtl { ttl_secs: u64 },
        #[error("proof bundle signer revocation check failed: {0}")] SignerRevocation(#[from] RevocationGuardError),
        #[error("pinned trust root is not a valid Ed25519 verifying key")] InvalidTrustRoot,
        #[error("proof bundle Ed25519 signature verification failed")] InvalidSignature,
        #[error("TCB freeze requires HumanWithBan5NegativeDeny for: {}", tcb_paths.join(", "))] TcbFreezeViolation { tcb_paths: Vec<String> },
        #[error("non-bypassable merge gate failed: {}", reasons.join("; "))] MandatoryGateFailed { reasons: Vec<String> },
    }
}
impl ShortCircuitDenial {
    pub fn non_claims(&self) -> Vec<String> {
        SHORT_CIRCUIT_NON_CLAIMS.map(ToString::to_string).to_vec()
    }
}
fn matches_basename(path: &str, allowed: &[&str]) -> bool {
    allowed.contains(&path.rsplit('/').next().unwrap_or(path))
}
fn check_proof_receipts(input: &MergeTrainInput, reasons: &mut Vec<String>) {
    let ok_ax: BTreeSet<&str> = STRICT_LEAN_AXIOMS.into_iter().collect();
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
                if let Some(ax) = r.used_axioms.iter().find(|a| !ok_ax.contains(a.as_str())) {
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
        let ok = input
            .negative_deny_receipts
            .iter()
            .any(|r| r.target_file == *ch && r.rejected_as_expected);
        if !ok {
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
    for f in input
        .drift_findings
        .iter()
        .filter(|f| f.strictly_weaker || f.has_concrete_witness)
    {
        reasons.push(format!(
            "weaker semantic drift or concrete witness on {}",
            f.symbol
        ));
    }
    check_proof_receipts(input, &mut reasons);
    check_ban5_receipts(input, &mut reasons);
    let admitted = reasons.is_empty();
    let mut h = blake3::Hasher::new();
    update_nul_parts(
        &mut h,
        &[
            b"kiln2.merge-train.vein-gate.v1",
            input.entry.repo.as_bytes(),
            input.entry.change_id.as_bytes(),
        ],
    );
    h.update(input.entry.head_digest.as_bytes());
    h.update(&[u8::from(admitted)]);
    update_nul_strs(&mut h, reasons.iter().map(String::as_str));
    let (change_id, gate_digest) = (
        input.entry.change_id.clone(),
        Blake3Hex64::hash_bytes(h.finalize().as_bytes()),
    );
    Ok(mk! { MergeGateVerdict { change_id, admitted, reasons, gate_digest } })
}
pub fn parse_non_placeholder_digest(
    wire: &str,
    field: &'static str,
) -> Result<Blake3Hex64, ShortCircuitDenial> {
    Blake3Hex64::parse_non_placeholder_wire(wire).map_err(|err| match err {
        CapabilityError::PlaceholderDigestForbidden => ShortCircuitDenial::PlaceholderDigest(field),
        _ => ShortCircuitDenial::InvalidField(field),
    })
}
fn require_non_placeholder(
    d: Blake3Hex64,
    f: &'static str,
) -> Result<Blake3Hex64, ShortCircuitDenial> {
    parse_non_placeholder_digest(&d.to_wire(), f)
}
pub fn canonical_subtree_digest(
    crate_or_check: &str,
    sources: Blake3Hex64,
    lockfile: Blake3Hex64,
    deny_toml: Blake3Hex64,
    toolchain: Blake3Hex64,
) -> Result<Blake3Hex64, ShortCircuitDenial> {
    let target = crate_or_check.trim();
    if target.is_empty() {
        return Err(ShortCircuitDenial::InvalidField("crate_or_check"));
    }
    let s = require_non_placeholder(sources, "sources_digest")?;
    let l = require_non_placeholder(lockfile, "lockfile_digest")?;
    let d = require_non_placeholder(deny_toml, "deny_toml_digest")?;
    let t = require_non_placeholder(toolchain, "toolchain_digest")?;
    Ok(Blake3Hex64::hash_bytes(&domain_hash_parts(&[
        b"kiln2.merge-train.subtree-input.v1\0",
        target.as_bytes(),
        b"\0",
        s.as_bytes(),
        l.as_bytes(),
        d.as_bytes(),
        t.as_bytes(),
    ])))
}
pub fn canonical_proof_attest_signing_bytes(b: &ProofAttestBundle) -> Vec<u8> {
    let ncs = b.non_claims.iter().map(|c| text(c)).collect();
    encode_canonical(&rec(
        PROOF_ATTEST_BUNDLE_SCHEMA,
        vec![
            text(&b.crate_or_check),
            text(&b.subtree_digest.to_wire()),
            text(&b.bao_root.to_wire()),
            int_u64(b.chunk_bytes),
            int_u64(b.total_bytes),
            text(b.mantle_store_path.as_str()),
            int_u64(b.aspen_lease_ttl_secs),
            text(&b.signer_key_id),
            PackedValue::Sequence(ncs),
        ],
    ))
}
fn map_bao_err(err: BaoCasError) -> ShortCircuitDenial {
    use {BaoCasError as B, ShortCircuitDenial as D};
    match err {
        B::SignerRevocation(e) => D::SignerRevocation(e),
        B::InvalidTrustRoot => D::InvalidTrustRoot,
        B::InvalidSignature => D::InvalidSignature,
        B::InvalidAttestation(f) => D::InvalidField(f),
        B::NonMantleStorePath => D::NonMantleStorePath,
        B::InvalidLeaseTtl { ttl_secs } => D::InvalidLeaseTtl { ttl_secs },
        B::InvalidGeometry(g) => D::InvalidBaoGeometry(g),
        B::EmptyRangePull | B::RangeOutOfBounds { .. } | B::InvalidPullSource => {
            D::InvalidField("bao_cas")
        }
    }
}
// r[impl kiln2.bao_cas.proof_carrying_merge_short_circuit]
pub fn verify_proof_attest_bundle(
    b: &ProofAttestBundle,
    expected_subtree_digest: Blake3Hex64,
    trust_root: &PinnedTrustRoot,
    rev_guard: &RevocationPolicyGuard,
    rev_snap: &RevocationSnapshot,
    now_ms: u64,
) -> Result<Blake3Hex64, ShortCircuitDenial> {
    use ShortCircuitDenial as D;
    let target = b.crate_or_check.trim();
    let tgt_ok = !target.is_empty() && !NON_BYPASSABLE_CHECKS.contains(&target);
    for (ok, field) in [
        (b.schema == PROOF_ATTEST_BUNDLE_SCHEMA, "schema"),
        (tgt_ok, "crate_or_check"),
        (!b.signer_key_id.trim().is_empty(), "signer_key_id"),
    ] {
        if !ok {
            return Err(D::InvalidField(field));
        }
    }
    let exp = require_non_placeholder(expected_subtree_digest, "expected_subtree_digest")?;
    let sub = require_non_placeholder(b.subtree_digest, "subtree_digest")?;
    let bao = require_non_placeholder(b.bao_root, "bao_root")?;
    if b.chunk_bytes != BAO_CHUNK_BYTES || !(1..=MAX_BAO_ARTIFACT_BYTES).contains(&b.total_bytes) {
        return Err(D::InvalidBaoGeometry(format!(
            "chunk_bytes={} total_bytes={}",
            b.chunk_bytes, b.total_bytes
        )));
    }
    let store = Some(b.mantle_store_path.clone());
    BaoLeasePin::admit(bao, store, b.aspen_lease_ttl_secs, b.non_claims.clone())
        .map_err(map_bao_err)?;
    if sub != exp {
        return Err(D::SubtreeDigestMismatch {
            target: target.into(),
        });
    }
    let bytes = canonical_proof_attest_signing_bytes(b);
    let signer = (b.signer_key_id.as_str(), b.signature_hex.as_str());
    verify_ed25519_attested(
        b"kiln2.merge-train-proof-receipt.v1\0",
        &bytes,
        signer,
        (trust_root, rev_guard, rev_snap),
        now_ms,
    )
    .map_err(map_bao_err)
}
fn check_tcb_freeze(
    changed: &[String],
    approval: TcbApprovalAttestation,
) -> Result<(), ShortCircuitDenial> {
    let tcb_paths = filter_sorted(changed, is_constitutional_tcb_path);
    if !tcb_paths.is_empty() && !approval.satisfies_tcb_freeze() {
        return Err(ShortCircuitDenial::TcbFreezeViolation { tcb_paths });
    }
    Ok(())
}
fn collect_expected_targets(
    targets: &[SubtreeTarget],
) -> Result<BTreeMap<&str, Blake3Hex64>, ShortCircuitDenial> {
    if targets.is_empty() {
        return Err(ShortCircuitDenial::InvalidField("required_targets"));
    }
    let mut out = BTreeMap::new();
    for t in targets {
        let name = t.crate_or_check.trim();
        if name.is_empty() {
            return Err(ShortCircuitDenial::InvalidField("crate_or_check"));
        }
        let d = require_non_placeholder(t.subtree_digest, "subtree_digest")?;
        if out.insert(name, d).is_some() {
            return Err(ShortCircuitDenial::InvalidField("duplicate_target"));
        }
    }
    Ok(out)
}
fn verify_submitted_bundles<'a>(
    req: &ShortCircuitRequest<'a>,
    expected: &BTreeMap<&'a str, Blake3Hex64>,
) -> Result<BTreeMap<&'a str, Blake3Hex64>, ShortCircuitDenial> {
    let mut proven = BTreeMap::new();
    for b in req.bundles {
        let name = b.crate_or_check.trim();
        let exp = expected.get(name).copied().ok_or_else(|| {
            if NON_BYPASSABLE_CHECKS.contains(&name) {
                ShortCircuitDenial::InvalidField("crate_or_check")
            } else {
                ShortCircuitDenial::SubtreeDigestMismatch {
                    target: name.into(),
                }
            }
        })?;
        let rcpt = verify_proof_attest_bundle(
            b,
            exp,
            req.trust_root,
            req.rev_guard,
            req.rev_snap,
            req.now_ms,
        )?;
        if proven.insert(name, rcpt).is_some() {
            return Err(ShortCircuitDenial::InvalidField("duplicate_bundle"));
        }
    }
    Ok(proven)
}
// r[impl kiln2.bao_cas.proof_carrying_merge_short_circuit]
pub fn evaluate_merge_train_short_circuit(
    req: &ShortCircuitRequest<'_>,
) -> Result<ShortCircuitPlan, ShortCircuitDenial> {
    check_tcb_freeze(&req.merge_input.changed_files, req.tcb_approval)?;
    require_non_placeholder(req.merge_input.entry.head_digest, "head_digest")?;
    let merge_verdict = evaluate_merge_gate(req.merge_input)
        .map_err(|_| ShortCircuitDenial::InvalidField("entry"))?;
    if !merge_verdict.admitted {
        return Err(ShortCircuitDenial::MandatoryGateFailed {
            reasons: merge_verdict.reasons,
        });
    }
    let expected = collect_expected_targets(req.required_targets)?;
    let proven = verify_submitted_bundles(req, &expected)?;
    let short_circuited: Vec<String> = proven.keys().map(|k| (*k).into()).collect();
    let must_execute: Vec<String> = expected
        .keys()
        .filter(|k| !proven.contains_key(*k))
        .map(|k| (*k).into())
        .collect();
    let bundle_receipts: Vec<Blake3Hex64> = proven.values().copied().collect();
    let mut h = blake3::Hasher::new();
    h.update(b"kiln2.merge-train-short-circuit.v1\0");
    h.update(merge_verdict.gate_digest.as_bytes());
    update_nul_strs(
        &mut h,
        short_circuited
            .iter()
            .chain(&must_execute)
            .map(String::as_str),
    );
    for r in &bundle_receipts {
        h.update(r.as_bytes());
    }
    let plan_digest = Blake3Hex64::hash_bytes(h.finalize().as_bytes());
    let non_claims = SHORT_CIRCUIT_NON_CLAIMS.map(ToString::to_string).to_vec();
    let (schema, change_id) = (
        SHORT_CIRCUIT_PLAN_SCHEMA.into(),
        merge_verdict.change_id.clone(),
    );
    Ok(mk! { ShortCircuitPlan {
        schema, change_id, merge_verdict, short_circuited, must_execute, bundle_receipts, plan_digest, non_claims,
    } })
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use revocation_view_core::{
        AuthenticityObservation, CompletenessObservation, CurrentnessDecision, EntryLimit,
        SnapshotInput, SourceGeneration, UnixTime,
    };

    use super::*;
    use crate::bao_cas::DEFAULT_ASPEN_LEASE_TTL_SECS;

    fn encode_hex_64(bytes: &[u8; 64]) -> String {
        let mut out = String::with_capacity(128);
        for &b in bytes {
            out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
        }
        out
    }

    fn sample_rev_snapshot(
        guard: &RevocationPolicyGuard,
        generation: u64,
        revoked: &[&str],
        completeness: CompletenessObservation,
        authenticity: AuthenticityObservation,
    ) -> Result<RevocationSnapshot, RevocationGuardError> {
        let mut entries = Vec::new();
        for id in revoked {
            entries.push(RevocationPolicyGuard::derive_entry_digest(id)?);
        }
        RevocationPolicyGuard::admit_snapshot(SnapshotInput {
            source: Some(guard.source()),
            generation: Some(
                SourceGeneration::new(generation).map_err(RevocationGuardError::Admission)?,
            ),
            observed_at: UnixTime::from_seconds(1_000),
            effective_from: UnixTime::from_seconds(1_000),
            expires_at: UnixTime::from_seconds(2_000),
            completeness,
            authenticity,
            entries,
            entry_limit: EntryLimit::new(64).map_err(RevocationGuardError::Admission)?,
        })
    }

    fn sign_bundle(
        key: &SigningKey,
        target: &str,
        subtree_digest: Blake3Hex64,
        store: StorePath,
    ) -> ProofAttestBundle {
        let mut b = ProofAttestBundle {
            schema: PROOF_ATTEST_BUNDLE_SCHEMA.into(),
            crate_or_check: target.into(),
            subtree_digest,
            bao_root: Blake3Hex64::hash_bytes(b"bao-root-16kib-bundle"),
            chunk_bytes: BAO_CHUNK_BYTES,
            total_bytes: BAO_CHUNK_BYTES * 2 + 128,
            mantle_store_path: store,
            aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
            signer_key_id: "valence-merge-signer-1".into(),
            signature_hex: String::new(),
            non_claims: vec![
                "Valence + proof-attest signature covers subtree digest only, not live peer blobs"
                    .into(),
            ],
        };
        let sig = key.sign(&canonical_proof_attest_signing_bytes(&b));
        b.signature_hex = encode_hex_64(&sig.to_bytes());
        b
    }

    struct Fixture {
        merge_input: MergeTrainInput,
        targets: Vec<SubtreeTarget>,
        bundle: ProofAttestBundle,
        signing_key: SigningKey,
        trust_root: PinnedTrustRoot,
        rev_guard: RevocationPolicyGuard,
        rev_snap: RevocationSnapshot,
    }

    fn sample_fixture() -> Result<Fixture, ShortCircuitDenial> {
        let store =
            StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-proof-bundle")
                .map_err(|_| ShortCircuitDenial::NonMantleStorePath)?;
        let sub_a = canonical_subtree_digest(
            "kiln-projections",
            Blake3Hex64::hash_bytes(b"proj-src-v1"),
            Blake3Hex64::hash_bytes(b"cargo-lock-v1"),
            Blake3Hex64::hash_bytes(b"deny-toml-v1"),
            Blake3Hex64::hash_bytes(b"mantle-toolchain-v1"),
        )?;
        let sub_b = canonical_subtree_digest(
            "kiln-domain",
            Blake3Hex64::hash_bytes(b"domain-src-v2"),
            Blake3Hex64::hash_bytes(b"cargo-lock-v1"),
            Blake3Hex64::hash_bytes(b"deny-toml-v1"),
            Blake3Hex64::hash_bytes(b"mantle-toolchain-v1"),
        )?;
        let signing_key = SigningKey::from_bytes(&[0x37u8; 32]);
        let trust_root = PinnedTrustRoot::from_pinned_bytes(signing_key.verifying_key().to_bytes())
            .map_err(|_| ShortCircuitDenial::InvalidTrustRoot)?;
        let bundle = sign_bundle(&signing_key, "kiln-projections", sub_a, store);
        let rev_guard = RevocationPolicyGuard::for_source_label("kiln2-valence-merge", 2)?;
        let rev_snap = sample_rev_snapshot(
            &rev_guard,
            2,
            &["valence-revoked-old"],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        let merge_input = MergeTrainInput {
            entry: MergeTrainEntry {
                change_id: "chg-merge-train-9a".into(),
                repo: "OnixResearch/kiln2".into(),
                head_digest: Blake3Hex64::hash_bytes(b"head-wave9a"),
                priority: 10,
            },
            changed_files: vec!["crates/kiln-domain/src/merge_train.rs".into()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: vec![NegativeDenyReceipt {
                target_file: "crates/kiln-domain/src/merge_train.rs".into(),
                test_name: "negative_deny_merge_train_short_circuit_fails_closed".into(),
                rejected_as_expected: true,
                receipt_digest: Blake3Hex64::hash_bytes(b"ban5-merge-train-receipt"),
            }],
        };
        Ok(Fixture {
            merge_input,
            targets: vec![
                SubtreeTarget {
                    crate_or_check: "kiln-projections".into(),
                    subtree_digest: sub_a,
                },
                SubtreeTarget {
                    crate_or_check: "kiln-domain".into(),
                    subtree_digest: sub_b,
                },
            ],
            bundle,
            signing_key,
            trust_root,
            rev_guard,
            rev_snap,
        })
    }

    #[test]
    fn verified_16kib_bao_ed25519_bundle_short_circuits_only_proven_crates()
    -> Result<(), ShortCircuitDenial> {
        let fx = sample_fixture()?;
        let req = ShortCircuitRequest {
            merge_input: &fx.merge_input,
            tcb_approval: TcbApprovalAttestation::HumanWithBan5NegativeDeny,
            required_targets: &fx.targets,
            bundles: core::slice::from_ref(&fx.bundle),
            trust_root: &fx.trust_root,
            rev_guard: &fx.rev_guard,
            rev_snap: &fx.rev_snap,
            now_ms: 1_500_000,
        };
        let plan_a = evaluate_merge_train_short_circuit(&req)?;
        let plan_b = evaluate_merge_train_short_circuit(&req)?;
        assert_eq!(plan_a, plan_b);
        assert_eq!(plan_a.schema, SHORT_CIRCUIT_PLAN_SCHEMA);
        assert_eq!(plan_a.short_circuited, vec!["kiln-projections".to_string()]);
        assert_eq!(plan_a.must_execute, vec!["kiln-domain".to_string()]);
        assert_eq!(plan_a.bundle_receipts.len(), 1);
        assert!(!plan_a.non_claims.is_empty());
        assert!(plan_a.merge_verdict.admitted);
        Ok(())
    }

    #[test]
    fn negative_deny_subtree_mismatch_placeholder_forged_sig_and_wrong_root_fail_closed()
    -> Result<(), ShortCircuitDenial> {
        let fx = sample_fixture()?;
        let now_ms = 1_500_000;

        // 1. Subtree digest mismatch fails closed.
        let mut wrong_sub = fx.targets.clone();
        if let Some(first) = wrong_sub.first_mut() {
            first.subtree_digest = Blake3Hex64::hash_bytes(b"drifted-lockfile-or-src");
        }
        let err = evaluate_merge_train_short_circuit(&ShortCircuitRequest {
            merge_input: &fx.merge_input,
            tcb_approval: TcbApprovalAttestation::HumanWithBan5NegativeDeny,
            required_targets: &wrong_sub,
            bundles: core::slice::from_ref(&fx.bundle),
            trust_root: &fx.trust_root,
            rev_guard: &fx.rev_guard,
            rev_snap: &fx.rev_snap,
            now_ms,
        });
        assert_eq!(
            err,
            Err(ShortCircuitDenial::SubtreeDigestMismatch {
                target: "kiln-projections".into(),
            })
        );
        if let Err(denial) = err {
            assert!(!denial.non_claims().is_empty());
        }

        // 2. Synthetic repeated-byte placeholder digest rejected via parse_non_placeholder_wire.
        let synth = format!("b3:{}", "1".repeat(64));
        assert_eq!(
            parse_non_placeholder_digest(&synth, "subtree_digest"),
            Err(ShortCircuitDenial::PlaceholderDigest("subtree_digest"))
        );
        let Ok(placeholder_digest) = Blake3Hex64::parse(&synth) else {
            return Err(ShortCircuitDenial::InvalidField("synth"));
        };
        let mut bad_bao = fx.bundle.clone();
        bad_bao.bao_root = placeholder_digest;
        assert_eq!(
            verify_proof_attest_bundle(
                &bad_bao,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &fx.rev_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::PlaceholderDigest("bao_root"))
        );

        // 3. Invalid Ed25519 signature and wrong PinnedTrustRoot fail closed.
        let mut forged = fx.bundle.clone();
        forged.signature_hex = "00".repeat(64);
        assert_eq!(
            verify_proof_attest_bundle(
                &forged,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &fx.rev_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::InvalidSignature)
        );
        let wrong_key = SigningKey::from_bytes(&[0x91u8; 32]);
        let wrong_root = PinnedTrustRoot::from_pinned_bytes(wrong_key.verifying_key().to_bytes())
            .map_err(|_| ShortCircuitDenial::InvalidTrustRoot)?;
        assert_eq!(
            verify_proof_attest_bundle(
                &fx.bundle,
                fx.bundle.subtree_digest,
                &wrong_root,
                &fx.rev_guard,
                &fx.rev_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::InvalidSignature)
        );
        assert_eq!(
            PinnedTrustRoot::from_pinned_bytes([0u8; 32]),
            Err(CapabilityError::WeakTrustRoot)
        );

        // 4. Tampered 16 KiB Bao root breaks Ed25519 signature fail closed.
        let mut tampered_bao = fx.bundle.clone();
        tampered_bao.bao_root = Blake3Hex64::hash_bytes(b"tampered-bao-root");
        assert_eq!(
            verify_proof_attest_bundle(
                &tampered_bao,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &fx.rev_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn negative_deny_revocation_and_tcb_freeze_fail_closed() -> Result<(), ShortCircuitDenial> {
        let fx = sample_fixture()?;
        let now_ms = 1_500_000;

        // 1. Revoked signer and expired/partial revocation snapshot fail closed.
        let revoked_snap = sample_rev_snapshot(
            &fx.rev_guard,
            2,
            &[fx.bundle.signer_key_id.as_str()],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        assert_eq!(
            verify_proof_attest_bundle(
                &fx.bundle,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &revoked_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::SignerRevocation(
                RevocationGuardError::CredentialRevoked
            ))
        );
        assert_eq!(
            verify_proof_attest_bundle(
                &fx.bundle,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &fx.rev_snap,
                2_001_000,
            ),
            Err(ShortCircuitDenial::SignerRevocation(
                RevocationGuardError::SnapshotNotCurrent(CurrentnessDecision::Expired)
            ))
        );

        // 2. Frozen TCB merge_train.rs without HumanWithBan5NegativeDeny fails closed.
        for bad_tcb in [
            TcbApprovalAttestation::None,
            TcbApprovalAttestation::HumanOnly,
        ] {
            assert_eq!(
                evaluate_merge_train_short_circuit(&ShortCircuitRequest {
                    merge_input: &fx.merge_input,
                    tcb_approval: bad_tcb,
                    required_targets: &fx.targets,
                    bundles: core::slice::from_ref(&fx.bundle),
                    trust_root: &fx.trust_root,
                    rev_guard: &fx.rev_guard,
                    rev_snap: &fx.rev_snap,
                    now_ms,
                }),
                Err(ShortCircuitDenial::TcbFreezeViolation {
                    tcb_paths: vec!["crates/kiln-domain/src/merge_train.rs".into()],
                })
            );
        }
        Ok(())
    }

    #[test]
    fn negative_deny_non_mantle_store_unbounded_ttl_and_empty_non_claims()
    -> Result<(), ShortCircuitDenial> {
        let fx = sample_fixture()?;
        let now_ms = 1_500_000;

        // Non-/mantle/store/ path, unbounded TTL (0 and >2_592_000), and empty non_claims fail closed.
        let Ok(nix_store) = StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-legacy")
        else {
            return Err(ShortCircuitDenial::NonMantleStorePath);
        };
        let bad_store = sign_bundle(
            &fx.signing_key,
            "kiln-projections",
            fx.bundle.subtree_digest,
            nix_store,
        );
        assert_eq!(
            verify_proof_attest_bundle(
                &bad_store,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &fx.rev_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::NonMantleStorePath)
        );
        for bad_ttl in [0u64, MAX_ASPEN_LEASE_TTL_SECS + 1] {
            let mut b = fx.bundle.clone();
            b.aspen_lease_ttl_secs = bad_ttl;
            assert_eq!(
                verify_proof_attest_bundle(
                    &b,
                    fx.bundle.subtree_digest,
                    &fx.trust_root,
                    &fx.rev_guard,
                    &fx.rev_snap,
                    now_ms,
                ),
                Err(ShortCircuitDenial::InvalidLeaseTtl { ttl_secs: bad_ttl })
            );
        }
        let mut empty_nc = fx.bundle.clone();
        empty_nc.non_claims.clear();
        assert_eq!(
            verify_proof_attest_bundle(
                &empty_nc,
                fx.bundle.subtree_digest,
                &fx.trust_root,
                &fx.rev_guard,
                &fx.rev_snap,
                now_ms,
            ),
            Err(ShortCircuitDenial::InvalidField("non_claims"))
        );
        Ok(())
    }

    #[test]
    fn negative_deny_ban5_lean_axioms_and_octet_seams_are_non_bypassable()
    -> Result<(), ShortCircuitDenial> {
        let fx = sample_fixture()?;
        let now_ms = 1_500_000;

        // Ban 5 negative-DENY, STRICT_LEAN_AXIOMS, and octet_seams_passed are strictly non-bypassable.
        let mut no_ban5 = fx.merge_input.clone();
        no_ban5.negative_deny_receipts.clear();
        assert!(matches!(
            evaluate_merge_train_short_circuit(&ShortCircuitRequest {
                merge_input: &no_ban5,
                tcb_approval: TcbApprovalAttestation::HumanWithBan5NegativeDeny,
                required_targets: &fx.targets,
                bundles: core::slice::from_ref(&fx.bundle),
                trust_root: &fx.trust_root,
                rev_guard: &fx.rev_guard,
                rev_snap: &fx.rev_snap,
                now_ms,
            }),
            Err(ShortCircuitDenial::MandatoryGateFailed { .. })
        ));

        let mut bad_lean = fx.merge_input.clone();
        bad_lean
            .changed_files
            .push("verification/EquivCerts.lean".into());
        bad_lean.proof_receipts.push(ProofCertReceipt {
            cert_file: "verification/EquivCerts.lean".into(),
            cert_blake3: Blake3Hex64::hash_bytes(b"cert"),
            audit_blake3: Blake3Hex64::hash_bytes(b"audit"),
            passed: true,
            axiom_audit_passed: true,
            verified_theorem_count: 1,
            used_axioms: vec!["sorryAx".into()],
        });
        assert!(matches!(
            evaluate_merge_train_short_circuit(&ShortCircuitRequest {
                merge_input: &bad_lean,
                tcb_approval: TcbApprovalAttestation::HumanWithBan5NegativeDeny,
                required_targets: &fx.targets,
                bundles: core::slice::from_ref(&fx.bundle),
                trust_root: &fx.trust_root,
                rev_guard: &fx.rev_guard,
                rev_snap: &fx.rev_snap,
                now_ms,
            }),
            Err(ShortCircuitDenial::MandatoryGateFailed { .. })
        ));

        let mut bad_octet = fx.merge_input;
        bad_octet.octet_seams_passed = false;
        assert!(matches!(
            evaluate_merge_train_short_circuit(&ShortCircuitRequest {
                merge_input: &bad_octet,
                tcb_approval: TcbApprovalAttestation::HumanWithBan5NegativeDeny,
                required_targets: &fx.targets,
                bundles: core::slice::from_ref(&fx.bundle),
                trust_root: &fx.trust_root,
                rev_guard: &fx.rev_guard,
                rev_snap: &fx.rev_snap,
                now_ms,
            }),
            Err(ShortCircuitDenial::MandatoryGateFailed { .. })
        ));
        Ok(())
    }
}
