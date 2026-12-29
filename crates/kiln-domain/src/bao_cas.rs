//! Pure `#![no_std]` 16 KiB Bao verified-streaming, Mantle CA Store planning, and Valence Ed25519
//! attestation kernel backed by `artifact-transfer-core`, `PinnedTrustRoot`, and `RevocationPolicyGuard`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use artifact_transfer_core::{
    ChunkingAlgorithm, DigestAlgorithm, EmptyArtifactPolicy, GeometryLimits, TaggedDigest,
    validate_geometry,
};
use ed25519_dalek::{Signature, VerifyingKey};
use molten_preserves_core::model::{PackedRecord, PackedValue};
use molten_preserves_core::writer::encode_canonical;
use revocation_view_core::{RevocationSnapshot, UnixTime};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::authority::{RevocationGuardError, RevocationPolicyGuard};
use crate::capabilities::{Blake3Hex64, PinnedTrustRoot, StorePath};

/// Canonical schema identifier for Bao + Mantle CA Store plans.
pub const BAO_CAS_PLAN_SCHEMA: &str = "kiln2.bao-cas-plan.v1";
/// Canonical schema identifier for Valence Ed25519 Bao attestations.
pub const BAO_ATTESTATION_SCHEMA: &str = "kiln2.bao-attestation.v1";
/// Standard Bao chunk group size used across Lattice `cas-share` and Mantle CA store (16 KiB).
pub const BAO_CHUNK_BYTES: u64 = 16_384;
/// Maximum artifact size admitted by one `BaoCasPlan` (4 GiB).
pub const MAX_BAO_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum Bao chunk count admitted in a single bounded plan (`65_536` chunks = 1 GiB @ 16 KiB).
pub const MAX_BAO_PLAN_CHUNKS: usize = 65_536;
/// Default Aspen `mantle-coord lease-pin` TTL in seconds (24 hours).
pub const DEFAULT_ASPEN_LEASE_TTL_SECS: u64 = 86_400;
/// Maximum Aspen `mantle-coord lease-pin` TTL in seconds (30 days).
pub const MAX_ASPEN_LEASE_TTL_SECS: u64 = 30 * 86_400;

/// Input specification describing one Bao-verified CA Store object.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoCasObjectSpec {
    pub bao_root: Blake3Hex64,
    pub total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mantle_store_path: Option<StorePath>,
    pub aspen_lease_ttl_secs: u64,
    pub require_signed_pull: bool,
}

/// Verified byte range request (`<offset>:<len>`) for partial Bao streaming pulls.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoRangeRequest {
    pub offset_bytes: u64,
    pub length_bytes: u64,
}

/// Deterministic, fail-closed Bao + Mantle CA Store plan with explicit `non_claims`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoCasPlan {
    pub schema: String,
    pub bao_root: Blake3Hex64,
    pub chunk_bytes: u64,
    pub total_bytes: u64,
    pub chunk_count: usize,
    pub final_chunk_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mantle_store_path: Option<StorePath>,
    pub aspen_lease_ttl_secs: u64,
    pub require_signed_pull: bool,
    pub lattice_cas_share_argv: Vec<String>,
    pub lattice_cas_pull_argv: Vec<String>,
    pub plan_digest: Blake3Hex64,
    pub non_claims: Vec<String>,
}

/// Valence Ed25519 attestation binding a [`BaoCasPlan`] to an out-of-band [`PinnedTrustRoot`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoAttestationEnvelope {
    pub schema: String,
    pub bao_root: Blake3Hex64,
    pub chunk_bytes: u64,
    pub total_bytes: u64,
    pub plan_digest: Blake3Hex64,
    pub mantle_store_path: StorePath,
    pub aspen_lease_ttl_secs: u64,
    pub signer_key_id: String,
    pub signature_hex: String,
    pub non_claims: Vec<String>,
}

/// Typed fail-closed error for Bao/CAS geometry, range, and attestation validation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum BaoCasError {
    #[error("Bao chunk geometry rejected: {0}")]
    InvalidGeometry(String),
    #[error("aspen_lease_ttl_secs ({ttl_secs}) must be in 1..={MAX_ASPEN_LEASE_TTL_SECS}")]
    InvalidLeaseTtl { ttl_secs: u64 },
    #[error("mantle_store_path must use canonical /mantle/store/ prefix")]
    NonMantleStorePath,
    #[error("Bao range pull length must be > 0")]
    EmptyRangePull,
    #[error("Bao range pull [{offset}..+{len}) exceeds artifact length {total}")]
    RangeOutOfBounds { offset: u64, len: u64, total: u64 },
    #[error("Bao pull source must be non-empty and free of control characters")]
    InvalidPullSource,
    #[error("invalid Bao attestation field: {0}")]
    InvalidAttestation(&'static str),
    #[error("Bao attestation signer revocation check failed: {0}")]
    SignerRevocation(#[from] RevocationGuardError),
    #[error("pinned trust root is not a valid Ed25519 verifying key")]
    InvalidTrustRoot,
    #[error("Bao attestation Ed25519 signature verification failed")]
    InvalidSignature,
}

fn build_fixed_chunk_lengths(total_bytes: u64) -> Result<Vec<u64>, BaoCasError> {
    if !(1..=MAX_BAO_ARTIFACT_BYTES).contains(&total_bytes) {
        return Err(BaoCasError::InvalidGeometry(format!(
            "total_bytes ({total_bytes}) must be in 1..={MAX_BAO_ARTIFACT_BYTES}"
        )));
    }
    let (full, rem) = (total_bytes / BAO_CHUNK_BYTES, total_bytes % BAO_CHUNK_BYTES);
    let to_usize = |v: u64| {
        usize::try_from(v).map_err(|_| BaoCasError::InvalidGeometry("chunk count > usize".into()))
    };
    let total_chunks = to_usize(full.saturating_add(u64::from(rem > 0)))?;
    if total_chunks > MAX_BAO_PLAN_CHUNKS {
        return Err(BaoCasError::InvalidGeometry(format!(
            "chunk count {total_chunks} exceeds max {MAX_BAO_PLAN_CHUNKS}"
        )));
    }
    let mut lengths = vec![BAO_CHUNK_BYTES; to_usize(full)?];
    lengths.extend((rem > 0).then_some(rem));
    Ok(lengths)
}

const DEFAULT_BAO_NON_CLAIMS: [&str; 2] = [
    "Bao chunk geometry validation does not prove network availability of peer blobs",
    "Mantle CA store ingest plan does not substitute for Ed25519 signature verification",
];

fn blake3_domain_hash(domain: &[u8], parts: &[&[u8]]) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

fn build_cas_argvs(spec: &BaoCasObjectSpec, source: &str) -> (Vec<String>, Vec<String>) {
    let split = |s: &str| s.split(' ').map(ToString::to_string).collect::<Vec<_>>();
    let mut share = split("lattice pre-commit cas-share --no-serve --mantle-store --lease-pin");
    share.extend(["--ttl-secs".into(), spec.aspen_lease_ttl_secs.to_string()]);
    share.extend(split("--sign --json"));
    let mut pull = split("lattice pre-commit cas-pull --expected-bao-root");
    pull.push(spec.bao_root.to_hex());
    pull.extend(spec.require_signed_pull.then(|| "--require-signed".into()));
    pull.extend(["--json".into(), source.into()]);
    (share, pull)
}

// r[impl kiln2.bao_cas.chunk_geometry]
// r[impl kiln2.bao_cas.mantle_store_and_lease_pin]
/// Validate 16 KiB Bao chunk geometry via `artifact-transfer-core` and emit a deterministic
/// [`BaoCasPlan`] targeting Lattice `cas-share` / `cas-pull` and Aspen `mantle-coord lease-pin`.
pub fn plan_bao_cas_object(
    spec: &BaoCasObjectSpec,
    pull_source: &str,
) -> Result<BaoCasPlan, BaoCasError> {
    let source = pull_source.trim();
    if source.is_empty() || source.chars().any(char::is_control) {
        return Err(BaoCasError::InvalidPullSource);
    }
    if spec.aspen_lease_ttl_secs == 0 || spec.aspen_lease_ttl_secs > MAX_ASPEN_LEASE_TTL_SECS {
        return Err(BaoCasError::InvalidLeaseTtl {
            ttl_secs: spec.aspen_lease_ttl_secs,
        });
    }
    if let Some(store_path) = &spec.mantle_store_path
        && !store_path.is_mantle_store()
    {
        return Err(BaoCasError::NonMantleStorePath);
    }

    let tagged = TaggedDigest::new(DigestAlgorithm::Blake3, *spec.bao_root.as_bytes());
    let chunk_lengths = build_fixed_chunk_lengths(spec.total_bytes)?;
    let validated = validate_geometry(
        spec.total_bytes,
        ChunkingAlgorithm::Fixed {
            chunk_bytes: BAO_CHUNK_BYTES,
        },
        &chunk_lengths,
        GeometryLimits {
            max_total_bytes: MAX_BAO_ARTIFACT_BYTES,
            max_chunks: MAX_BAO_PLAN_CHUNKS,
            empty_artifact: EmptyArtifactPolicy::Reject,
        },
    )
    .map_err(|err| BaoCasError::InvalidGeometry(format!("{err}")))?;

    let final_chunk_bytes = validated
        .ranges
        .last()
        .map_or(0, |range| range.length_bytes);
    let (share_argv, pull_argv) = build_cas_argvs(spec, source);

    let plan_digest = blake3_domain_hash(
        b"kiln2.bao-cas-plan.v1\0",
        &[
            tagged.as_bytes(),
            &validated.total_bytes.to_le_bytes(),
            &spec.aspen_lease_ttl_secs.to_le_bytes(),
            &[u8::from(spec.require_signed_pull)],
        ],
    );

    Ok(BaoCasPlan {
        schema: BAO_CAS_PLAN_SCHEMA.to_string(),
        bao_root: spec.bao_root,
        chunk_bytes: BAO_CHUNK_BYTES,
        total_bytes: validated.total_bytes,
        chunk_count: validated.ranges.len(),
        final_chunk_bytes,
        mantle_store_path: spec.mantle_store_path.clone(),
        aspen_lease_ttl_secs: spec.aspen_lease_ttl_secs,
        require_signed_pull: spec.require_signed_pull,
        lattice_cas_share_argv: share_argv,
        lattice_cas_pull_argv: pull_argv,
        plan_digest,
        non_claims: DEFAULT_BAO_NON_CLAIMS.map(ToString::to_string).to_vec(),
    })
}

// r[impl kiln2.bao_cas.verified_range_pull]
/// Validate a partial Bao verified-streaming byte range request against a [`BaoCasPlan`]
/// and return the `(start_chunk, end_chunk_inclusive)` indices required for verification.
pub fn validate_bao_range_pull(
    plan: &BaoCasPlan,
    range: BaoRangeRequest,
) -> Result<(usize, usize), BaoCasError> {
    let (offset, len, total) = (range.offset_bytes, range.length_bytes, plan.total_bytes);
    if len == 0 {
        return Err(BaoCasError::EmptyRangePull);
    }
    let Some(end_exclusive) = offset.checked_add(len).filter(|&end| end <= total) else {
        return Err(BaoCasError::RangeOutOfBounds { offset, len, total });
    };
    let to_chunk = |byte: u64| {
        usize::try_from(byte / BAO_CHUNK_BYTES)
            .map_err(|_| BaoCasError::InvalidGeometry("chunk exceeds platform usize".into()))
    };
    Ok((to_chunk(offset)?, to_chunk(end_exclusive - 1)?))
}

fn decode_sig_hex_64(raw: &str) -> Option<[u8; 64]> {
    if raw.len() != 128 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 64];
    let mut bytes = raw.bytes();
    for slot in &mut out {
        *slot = (nibble(bytes.next()?)? << 4) | nibble(bytes.next()?)?;
    }
    Some(out)
}

// r[impl kiln2.bao_cas.valence_ed25519_attestation]
/// Build Kamacite packed canonical Preserves v2 signing bytes binding a [`BaoCasPlan`] and signer ID.
pub fn canonical_bao_attestation_signing_bytes(plan: &BaoCasPlan, signer_key_id: &str) -> Vec<u8> {
    let store = plan
        .mantle_store_path
        .as_ref()
        .map_or("", StorePath::as_str);
    let int = |v: u64| PackedValue::SignedInteger(i128::from(v).into());
    let record = PackedValue::Record(PackedRecord {
        label: Box::new(PackedValue::Symbol(BAO_ATTESTATION_SCHEMA.into())),
        fields: vec![
            PackedValue::String(plan.bao_root.to_wire()),
            int(BAO_CHUNK_BYTES),
            int(plan.total_bytes),
            PackedValue::String(plan.plan_digest.to_wire()),
            PackedValue::String(store.into()),
            int(plan.aspen_lease_ttl_secs),
            PackedValue::String(signer_key_id.into()),
        ],
    });
    encode_canonical(&record)
}

fn validate_envelope_matches_plan(
    p: &BaoCasPlan,
    e: &BaoAttestationEnvelope,
) -> Result<(), BaoCasError> {
    let req = |ok: bool, f| ok.then_some(()).ok_or(BaoCasError::InvalidAttestation(f));
    let claims_ok = !e.non_claims.is_empty() && e.non_claims.iter().all(|c| !c.trim().is_empty());
    let path_ok = p.mantle_store_path.as_ref() == Some(&e.mantle_store_path)
        && e.mantle_store_path.is_mantle_store();
    let ttl_ok = e.aspen_lease_ttl_secs == p.aspen_lease_ttl_secs
        && (1..=MAX_ASPEN_LEASE_TTL_SECS).contains(&e.aspen_lease_ttl_secs);
    let len_ok =
        e.total_bytes == p.total_bytes && (1..=MAX_BAO_ARTIFACT_BYTES).contains(&p.total_bytes);
    let chunk_ok = e.chunk_bytes == BAO_CHUNK_BYTES && p.chunk_bytes == BAO_CHUNK_BYTES;
    req(e.schema == BAO_ATTESTATION_SCHEMA, "schema")?;
    req(claims_ok, "non_claims")?;
    req(!e.signer_key_id.trim().is_empty(), "signer_key_id")?;
    req(chunk_ok, "chunk_bytes")?;
    req(e.bao_root == p.bao_root, "bao_root")?;
    req(len_ok, "total_bytes")?;
    req(e.plan_digest == p.plan_digest, "plan_digest")?;
    req(path_ok, "mantle_store_path")?;
    req(ttl_ok, "aspen_lease_ttl_secs")
}

// r[impl kiln2.bao_cas.valence_ed25519_attestation]
/// Verify a Valence Ed25519 [`BaoAttestationEnvelope`] against an out-of-band [`PinnedTrustRoot`]
/// and a current [`RevocationPolicyGuard`] snapshot, returning a deterministic receipt digest.
pub fn verify_bao_attestation(
    plan: &BaoCasPlan,
    envelope: &BaoAttestationEnvelope,
    trust_root: &PinnedTrustRoot,
    revocation_guard: &RevocationPolicyGuard,
    revocation_snapshot: &RevocationSnapshot,
    now_ms: u64,
) -> Result<Blake3Hex64, BaoCasError> {
    validate_envelope_matches_plan(plan, envelope)?;
    revocation_guard.admit_credential_id(
        revocation_snapshot,
        UnixTime::from_seconds(now_ms / 1_000),
        &envelope.signer_key_id,
    )?;
    let vk = VerifyingKey::from_bytes(trust_root.as_bytes())
        .map_err(|_| BaoCasError::InvalidTrustRoot)?;
    let sig_bytes = decode_sig_hex_64(&envelope.signature_hex)
        .ok_or(BaoCasError::InvalidAttestation("signature_hex"))?;
    let signing_bytes = canonical_bao_attestation_signing_bytes(plan, &envelope.signer_key_id);
    vk.verify_strict(&signing_bytes, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| BaoCasError::InvalidSignature)?;
    Ok(blake3_domain_hash(
        b"kiln2.bao-attestation-receipt.v1\0",
        &[&signing_bytes, trust_root.as_bytes(), &sig_bytes],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bao_cas_plan_validates_16kib_geometry_and_range_pulls() {
        let store_path =
            StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-cas");
        assert!(store_path.is_ok());
        let Ok(store_path) = store_path else {
            return;
        };

        let spec = BaoCasObjectSpec {
            bao_root: Blake3Hex64::hash_bytes(b"bao-root-payload"),
            total_bytes: BAO_CHUNK_BYTES * 2 + 512,
            mantle_store_path: Some(store_path),
            aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
            require_signed_pull: true,
        };
        let plan = plan_bao_cas_object(&spec, "blob-ticket-sample");
        assert!(plan.is_ok());
        let Ok(plan) = plan else {
            return;
        };
        assert_eq!(plan.chunk_bytes, 16_384);
        assert_eq!(plan.chunk_count, 3);
        assert_eq!(plan.final_chunk_bytes, 512);
        assert!(!plan.non_claims.is_empty());

        let chunks = validate_bao_range_pull(
            &plan,
            BaoRangeRequest {
                offset_bytes: BAO_CHUNK_BYTES - 64,
                length_bytes: 128,
            },
        );
        assert_eq!(chunks, Ok((0, 1)));

        assert_eq!(
            validate_bao_range_pull(
                &plan,
                BaoRangeRequest {
                    offset_bytes: 0,
                    length_bytes: 0,
                }
            ),
            Err(BaoCasError::EmptyRangePull)
        );
        assert!(matches!(
            validate_bao_range_pull(
                &plan,
                BaoRangeRequest {
                    offset_bytes: plan.total_bytes,
                    length_bytes: 1,
                }
            ),
            Err(BaoCasError::RangeOutOfBounds { .. })
        ));
    }

    #[test]
    fn bao_cas_rejects_nix_store_path_zero_ttl_and_zero_bytes() {
        let nix_path = StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-legacy");
        assert!(nix_path.is_ok());
        let Ok(nix_path) = nix_path else {
            return;
        };
        let bad_store = BaoCasObjectSpec {
            bao_root: Blake3Hex64::hash_bytes(b"bao"),
            total_bytes: 1024,
            mantle_store_path: Some(nix_path),
            aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
            require_signed_pull: true,
        };
        assert_eq!(
            plan_bao_cas_object(&bad_store, "blob-1"),
            Err(BaoCasError::NonMantleStorePath)
        );

        let bad_ttl = BaoCasObjectSpec {
            mantle_store_path: None,
            aspen_lease_ttl_secs: 0,
            ..bad_store.clone()
        };
        assert_eq!(
            plan_bao_cas_object(&bad_ttl, "blob-1"),
            Err(BaoCasError::InvalidLeaseTtl { ttl_secs: 0 })
        );

        let zero_bytes = BaoCasObjectSpec {
            mantle_store_path: None,
            total_bytes: 0,
            ..bad_store
        };
        assert!(matches!(
            plan_bao_cas_object(&zero_bytes, "blob-1"),
            Err(BaoCasError::InvalidGeometry(_))
        ));
    }

    fn encode_hex_64(bytes: &[u8; 64]) -> String {
        let mut out = String::with_capacity(128);
        for &b in bytes {
            let hi = char::from_digit(u32::from(b >> 4), 16).unwrap_or('0');
            let lo = char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0');
            out.push(hi);
            out.push(lo);
        }
        out
    }

    fn sample_revocation_snapshot(
        guard: &RevocationPolicyGuard,
        generation: u64,
        revoked_ids: &[&str],
        completeness: revocation_view_core::CompletenessObservation,
        authenticity: revocation_view_core::AuthenticityObservation,
    ) -> Result<RevocationSnapshot, RevocationGuardError> {
        let mut entries = Vec::new();
        for id in revoked_ids {
            entries.push(RevocationPolicyGuard::derive_entry_digest(id)?);
        }
        RevocationPolicyGuard::admit_snapshot(revocation_view_core::SnapshotInput {
            source: Some(guard.source()),
            generation: Some(
                revocation_view_core::SourceGeneration::new(generation)
                    .map_err(RevocationGuardError::Admission)?,
            ),
            observed_at: UnixTime::from_seconds(1_000),
            effective_from: UnixTime::from_seconds(1_000),
            expires_at: UnixTime::from_seconds(2_000),
            completeness,
            authenticity,
            entries,
            entry_limit: revocation_view_core::EntryLimit::new(64)
                .map_err(RevocationGuardError::Admission)?,
        })
    }

    fn sample_signed_attestation() -> Result<
        (
            BaoCasPlan,
            BaoAttestationEnvelope,
            PinnedTrustRoot,
            RevocationPolicyGuard,
            RevocationSnapshot,
        ),
        BaoCasError,
    > {
        use ed25519_dalek::{Signer, SigningKey};
        use revocation_view_core::{AuthenticityObservation, CompletenessObservation};

        let store_path =
            StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-attested")
                .map_err(|_| BaoCasError::NonMantleStorePath)?;
        let spec = BaoCasObjectSpec {
            bao_root: Blake3Hex64::hash_bytes(b"attested-bao-root"),
            total_bytes: BAO_CHUNK_BYTES * 3 + 256,
            mantle_store_path: Some(store_path.clone()),
            aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
            require_signed_pull: true,
        };
        let plan = plan_bao_cas_object(&spec, "blob-ticket-attested")?;
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let trust_root = PinnedTrustRoot::from_pinned_bytes(signing_key.verifying_key().to_bytes())
            .map_err(|_| BaoCasError::InvalidTrustRoot)?;
        let signer_key_id = "valence-signer-prod-1".to_string();
        let signing_bytes = canonical_bao_attestation_signing_bytes(&plan, &signer_key_id);
        let sig = signing_key.sign(&signing_bytes);
        let envelope = BaoAttestationEnvelope {
            schema: BAO_ATTESTATION_SCHEMA.to_string(),
            bao_root: plan.bao_root,
            chunk_bytes: plan.chunk_bytes,
            total_bytes: plan.total_bytes,
            plan_digest: plan.plan_digest,
            mantle_store_path: store_path,
            aspen_lease_ttl_secs: plan.aspen_lease_ttl_secs,
            signer_key_id,
            signature_hex: encode_hex_64(&sig.to_bytes()),
            non_claims: vec![
                "Ed25519 attestation proves signer commitment to Bao root, not live peer chunk availability"
                    .to_string(),
            ],
        };
        let guard = RevocationPolicyGuard::for_source_label("kiln2-valence-ca", 2)?;
        let snapshot = sample_revocation_snapshot(
            &guard,
            2,
            &["valence-signer-revoked"],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        Ok((plan, envelope, trust_root, guard, snapshot))
    }

    #[test]
    fn verify_bao_attestation_accepts_valid_ed25519_signed_envelope() -> Result<(), BaoCasError> {
        let (plan, envelope, trust_root, guard, snapshot) = sample_signed_attestation()?;
        let receipt_a =
            verify_bao_attestation(&plan, &envelope, &trust_root, &guard, &snapshot, 1_500_000)?;
        let receipt_b =
            verify_bao_attestation(&plan, &envelope, &trust_root, &guard, &snapshot, 1_500_000)?;
        assert_eq!(receipt_a, receipt_b);
        assert_ne!(receipt_a, plan.plan_digest);
        Ok(())
    }

    #[test]
    fn negative_deny_bao_attestation_rejects_forged_sig_tampering_and_wrong_root()
    -> Result<(), BaoCasError> {
        use ed25519_dalek::SigningKey;

        let (plan, envelope, trust_root, guard, snapshot) = sample_signed_attestation()?;
        let now_ms = 1_500_000;

        let mut forged = envelope.clone();
        forged.signature_hex = "00".repeat(64);
        assert_eq!(
            verify_bao_attestation(&plan, &forged, &trust_root, &guard, &snapshot, now_ms),
            Err(BaoCasError::InvalidSignature)
        );

        let mut bad_hex = envelope.clone();
        bad_hex.signature_hex = "AA".repeat(64);
        assert_eq!(
            verify_bao_attestation(&plan, &bad_hex, &trust_root, &guard, &snapshot, now_ms),
            Err(BaoCasError::InvalidAttestation("signature_hex"))
        );

        let wrong_key = SigningKey::from_bytes(&[0x99u8; 32]);
        let wrong_root = PinnedTrustRoot::from_pinned_bytes(wrong_key.verifying_key().to_bytes())
            .map_err(|_| BaoCasError::InvalidTrustRoot)?;
        assert_eq!(
            verify_bao_attestation(&plan, &envelope, &wrong_root, &guard, &snapshot, now_ms),
            Err(BaoCasError::InvalidSignature)
        );

        let mut tampered_root = plan.clone();
        tampered_root.bao_root = Blake3Hex64::hash_bytes(b"tampered-root");
        assert_eq!(
            verify_bao_attestation(
                &tampered_root,
                &envelope,
                &trust_root,
                &guard,
                &snapshot,
                now_ms
            ),
            Err(BaoCasError::InvalidAttestation("bao_root"))
        );

        let mut tampered_digest = plan.clone();
        tampered_digest.plan_digest = Blake3Hex64::hash_bytes(b"tampered-digest");
        assert_eq!(
            verify_bao_attestation(
                &tampered_digest,
                &envelope,
                &trust_root,
                &guard,
                &snapshot,
                now_ms
            ),
            Err(BaoCasError::InvalidAttestation("plan_digest"))
        );

        let mut tampered_total = plan.clone();
        tampered_total.total_bytes = plan.total_bytes + 1;
        assert_eq!(
            verify_bao_attestation(
                &tampered_total,
                &envelope,
                &trust_root,
                &guard,
                &snapshot,
                now_ms
            ),
            Err(BaoCasError::InvalidAttestation("total_bytes"))
        );

        let mut empty_claims = envelope.clone();
        empty_claims.non_claims.clear();
        assert_eq!(
            verify_bao_attestation(&plan, &empty_claims, &trust_root, &guard, &snapshot, now_ms),
            Err(BaoCasError::InvalidAttestation("non_claims"))
        );

        let mut bad_schema = envelope;
        bad_schema.schema = "kiln2.bao-attestation.v0".to_string();
        assert_eq!(
            verify_bao_attestation(&plan, &bad_schema, &trust_root, &guard, &snapshot, now_ms),
            Err(BaoCasError::InvalidAttestation("schema"))
        );
        Ok(())
    }

    #[test]
    fn negative_deny_bao_attestation_rejects_revoked_stale_partial_and_unverified_signer()
    -> Result<(), BaoCasError> {
        use revocation_view_core::{
            AuthenticityObservation, CompletenessObservation, CurrentnessDecision,
        };

        let (plan, envelope, trust_root, guard, current_snap) = sample_signed_attestation()?;

        let revoked_snap = sample_revocation_snapshot(
            &guard,
            2,
            &[envelope.signer_key_id.as_str()],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        assert_eq!(
            verify_bao_attestation(
                &plan,
                &envelope,
                &trust_root,
                &guard,
                &revoked_snap,
                1_500_000
            ),
            Err(BaoCasError::SignerRevocation(
                RevocationGuardError::CredentialRevoked
            ))
        );

        assert_eq!(
            verify_bao_attestation(
                &plan,
                &envelope,
                &trust_root,
                &guard,
                &current_snap,
                2_001_000
            ),
            Err(BaoCasError::SignerRevocation(
                RevocationGuardError::SnapshotNotCurrent(CurrentnessDecision::Expired)
            ))
        );

        let partial_snap = sample_revocation_snapshot(
            &guard,
            2,
            &[],
            CompletenessObservation::Partial,
            AuthenticityObservation::Verified,
        )?;
        assert_eq!(
            verify_bao_attestation(
                &plan,
                &envelope,
                &trust_root,
                &guard,
                &partial_snap,
                1_500_000
            ),
            Err(BaoCasError::SignerRevocation(
                RevocationGuardError::SnapshotNotCurrent(CurrentnessDecision::Incomplete)
            ))
        );

        let unverified_snap = sample_revocation_snapshot(
            &guard,
            2,
            &[],
            CompletenessObservation::Complete,
            AuthenticityObservation::Unverified,
        )?;
        assert_eq!(
            verify_bao_attestation(
                &plan,
                &envelope,
                &trust_root,
                &guard,
                &unverified_snap,
                1_500_000
            ),
            Err(BaoCasError::SignerRevocation(
                RevocationGuardError::SnapshotNotCurrent(CurrentnessDecision::Unauthenticated)
            ))
        );
        Ok(())
    }
}
