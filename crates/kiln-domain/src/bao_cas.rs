//! Pure `#![no_std]` 16 KiB Bao verified-streaming, Mantle CA Store planning, and Valence Ed25519
//! attestation kernel backed by `artifact-transfer-core` and `molten-retention-core`.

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
use molten_retention_core::holds::anchor::{PinInput, parse_pin, pin_value};
use molten_retention_core::holds::standing::{ClassProfileInput, class_profile_value};
use molten_retention_core::{digest as rdigest, guard as rguard, vocab};
use revocation_view_core::{RevocationSnapshot, UnixTime};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::authority::{RevocationGuardError, RevocationPolicyGuard};
use crate::capabilities::{Blake3Hex64, PinnedTrustRoot, StorePath, domain_hash_parts};

pub const BAO_CAS_PLAN_SCHEMA: &str = "kiln2.bao-cas-plan.v1";
pub const BAO_ATTESTATION_SCHEMA: &str = "kiln2.bao-attestation.v1";
pub const BAO_CHUNK_BYTES: u64 = 16_384;
pub const MAX_BAO_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_BAO_PLAN_CHUNKS: usize = 65_536;
pub const DEFAULT_ASPEN_LEASE_TTL_SECS: u64 = 86_400;
pub const MAX_ASPEN_LEASE_TTL_SECS: u64 = 30 * 86_400;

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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoRangeRequest {
    pub offset_bytes: u64,
    pub length_bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoLeasePin {
    pub pin_ref: String,
    pub object_ref: String,
    pub retention_class: String,
    pub ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mantle_store_path: Option<StorePath>,
    pub summary: String,
    pub non_claims: Vec<String>,
}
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
const DEFAULT_BAO_NON_CLAIMS: [&str; 2] = [
    "Bao chunk geometry validation does not prove network availability of peer blobs",
    "Mantle CA store ingest plan does not substitute for Ed25519 signature verification",
];
impl BaoLeasePin {
    pub fn admit(
        bao_root: Blake3Hex64,
        mantle_store_path: Option<StorePath>,
        ttl_secs: u64,
        non_claims: Vec<String>,
    ) -> Result<Self, BaoCasError> {
        let pol = rguard::synthetic_ref("kiln2.bao-cas.policy.v1");
        let own = rguard::synthetic_ref("kiln2.bao-cas.owner.v1");
        let prof = ClassProfileInput {
            class_name: vocab::CLASS_PUBLIC_ARTIFACT.into(),
            minimum_age_seconds: ttl_secs,
            maximum_age_seconds: Some(MAX_ASPEN_LEASE_TTL_SECS),
            deletion_authority_ref: own.clone(),
            policy_refs: vec![pol.clone()],
            has_secret_redaction_hook: false,
            has_remote_gc_plan: true,
            can_compact: false,
        };
        if ttl_secs == 0 || class_profile_value(&prof).is_err() {
            return Err(BaoCasError::InvalidLeaseTtl { ttl_secs });
        }
        if mantle_store_path
            .as_ref()
            .is_some_and(|p| !p.is_mantle_store())
        {
            return Err(BaoCasError::NonMantleStorePath);
        }
        let nc_ok = !non_claims.is_empty()
            && non_claims.iter().all(|c| !c.trim().is_empty())
            && rguard::validate_diagnostics(&non_claims, "non_claims").is_ok();
        if !nc_ok {
            return Err(BaoCasError::InvalidAttestation("non_claims"));
        }
        let path_sfx = mantle_store_path.as_ref().map_or("", StorePath::as_str);
        let pin_in = PinInput {
            object_ref: format!("blake3:{}", bao_root.to_hex()),
            object_kind: "bao-cas-object".into(),
            retention_class: vocab::CLASS_PUBLIC_ARTIFACT.into(),
            source: vocab::SOURCE_ARTIFACT.into(),
            reason: format!("mantle-coord-lease-pin:{ttl_secs}s:{path_sfx}"),
            owner_ref: own,
            expiry_ref: Some(rguard::synthetic_ref(&format!("ttl:{ttl_secs}"))),
            policy_refs: vec![pol],
            evidence_refs: Vec::new(),
            has_authority: true,
        };
        let geom = |e: molten_retention_core::failure::KernelError| {
            BaoCasError::InvalidGeometry(e.to_string())
        };
        let pin = parse_pin(&pin_value(&pin_in).map_err(geom)?).map_err(geom)?;
        let summary = rdigest::summary(&pin.value).map_err(geom)?;
        Ok(Self {
            pin_ref: pin.pin_ref,
            object_ref: pin.object_ref,
            retention_class: pin.retention_class,
            ttl_secs,
            mantle_store_path,
            summary,
            non_claims,
        })
    }
}
impl BaoCasPlan {
    pub fn lease_pin(&self) -> Result<BaoLeasePin, BaoCasError> {
        BaoLeasePin::admit(
            self.bao_root,
            self.mantle_store_path.clone(),
            self.aspen_lease_ttl_secs,
            self.non_claims.clone(),
        )
    }
}
fn build_fixed_chunk_lengths(total_bytes: u64) -> Result<Vec<u64>, BaoCasError> {
    if !(1..=MAX_BAO_ARTIFACT_BYTES).contains(&total_bytes) {
        return Err(BaoCasError::InvalidGeometry(format!(
            "total_bytes ({total_bytes}) out of range"
        )));
    }
    let (full, rem) = (total_bytes / BAO_CHUNK_BYTES, total_bytes % BAO_CHUNK_BYTES);
    let to_u = |v: u64| {
        usize::try_from(v).map_err(|_| BaoCasError::InvalidGeometry("chunk > usize".into()))
    };
    let total = to_u(full.saturating_add(u64::from(rem > 0)))?;
    if total > MAX_BAO_PLAN_CHUNKS {
        return Err(BaoCasError::InvalidGeometry(format!(
            "chunk count {total} > {MAX_BAO_PLAN_CHUNKS}"
        )));
    }
    let mut lengths = vec![BAO_CHUNK_BYTES; to_u(full)?];
    lengths.extend((rem > 0).then_some(rem));
    Ok(lengths)
}
fn build_cas_argvs(spec: &BaoCasObjectSpec, source: &str) -> (Vec<String>, Vec<String>) {
    let sp = |s: &str| s.split(' ').map(ToString::to_string).collect::<Vec<_>>();
    let mut share = sp("lattice pre-commit cas-share --no-serve --mantle-store --lease-pin");
    share.extend(["--ttl-secs".into(), spec.aspen_lease_ttl_secs.to_string()]);
    share.extend(sp("--sign --json"));
    let mut pull = sp("lattice pre-commit cas-pull --expected-bao-root");
    pull.push(spec.bao_root.to_hex());
    pull.extend(spec.require_signed_pull.then(|| "--require-signed".into()));
    pull.extend(["--json".into(), source.into()]);
    (share, pull)
}
// r[impl kiln2.bao_cas.chunk_geometry]
// r[impl kiln2.bao_cas.mantle_store_and_lease_pin]
// r[impl kiln2.domain_authority.aspen_retention_and_coordination_delegation]
pub fn plan_bao_cas_object(
    spec: &BaoCasObjectSpec,
    pull_source: &str,
) -> Result<BaoCasPlan, BaoCasError> {
    let src = pull_source.trim();
    if rguard::validate_name(src, "pull_source").is_err() || src.chars().any(char::is_control) {
        return Err(BaoCasError::InvalidPullSource);
    }
    let non_claims = DEFAULT_BAO_NON_CLAIMS.map(ToString::to_string).to_vec();
    let pin = BaoLeasePin::admit(
        spec.bao_root,
        spec.mantle_store_path.clone(),
        spec.aspen_lease_ttl_secs,
        non_claims.clone(),
    )?;
    let tagged = TaggedDigest::new(DigestAlgorithm::Blake3, *spec.bao_root.as_bytes());
    let lens = build_fixed_chunk_lengths(spec.total_bytes)?;
    let lim = GeometryLimits {
        max_total_bytes: MAX_BAO_ARTIFACT_BYTES,
        max_chunks: MAX_BAO_PLAN_CHUNKS,
        empty_artifact: EmptyArtifactPolicy::Reject,
    };
    let algo = ChunkingAlgorithm::Fixed {
        chunk_bytes: BAO_CHUNK_BYTES,
    };
    let val = validate_geometry(spec.total_bytes, algo, &lens, lim)
        .map_err(|e| BaoCasError::InvalidGeometry(e.to_string()))?;
    let (lattice_cas_share_argv, lattice_cas_pull_argv) = build_cas_argvs(spec, src);
    let plan_digest = Blake3Hex64::hash_bytes(&domain_hash_parts(&[
        b"kiln2.bao-cas-plan.v1\0",
        tagged.as_bytes(),
        pin.pin_ref.as_bytes(),
        &val.total_bytes.to_le_bytes(),
        &spec.aspen_lease_ttl_secs.to_le_bytes(),
        &[u8::from(spec.require_signed_pull)],
    ]));
    Ok(BaoCasPlan {
        schema: BAO_CAS_PLAN_SCHEMA.into(),
        bao_root: spec.bao_root,
        chunk_bytes: BAO_CHUNK_BYTES,
        total_bytes: val.total_bytes,
        chunk_count: val.ranges.len(),
        final_chunk_bytes: val.ranges.last().map_or(0, |r| r.length_bytes),
        mantle_store_path: spec.mantle_store_path.clone(),
        aspen_lease_ttl_secs: spec.aspen_lease_ttl_secs,
        require_signed_pull: spec.require_signed_pull,
        lattice_cas_share_argv,
        lattice_cas_pull_argv,
        plan_digest,
        non_claims,
    })
}
// r[impl kiln2.bao_cas.verified_range_pull]
pub fn validate_bao_range_pull(
    plan: &BaoCasPlan,
    r: BaoRangeRequest,
) -> Result<(usize, usize), BaoCasError> {
    let (offset, len, total) = (r.offset_bytes, r.length_bytes, plan.total_bytes);
    if len == 0 {
        return Err(BaoCasError::EmptyRangePull);
    }
    let Some(end) = offset.checked_add(len).filter(|&e| e <= total) else {
        return Err(BaoCasError::RangeOutOfBounds { offset, len, total });
    };
    let c = |b: u64| {
        usize::try_from(b / BAO_CHUNK_BYTES)
            .map_err(|_| BaoCasError::InvalidGeometry("chunk > usize".into()))
    };
    Ok((c(offset)?, c(end - 1)?))
}
fn decode_sig_hex_64(raw: &str) -> Option<[u8; 64]> {
    if raw.len() != 128 {
        return None;
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (mut out, mut bytes) = ([0u8; 64], raw.bytes());
    for slot in &mut out {
        *slot = (nib(bytes.next()?)? << 4) | nib(bytes.next()?)?;
    }
    Some(out)
}
// r[impl kiln2.bao_cas.valence_ed25519_attestation]
pub fn canonical_bao_attestation_signing_bytes(plan: &BaoCasPlan, signer_key_id: &str) -> Vec<u8> {
    let store = plan
        .mantle_store_path
        .as_ref()
        .map_or("", StorePath::as_str);
    let int = |v: u64| PackedValue::SignedInteger(i128::from(v).into());
    encode_canonical(&PackedValue::Record(PackedRecord {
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
    }))
}
fn validate_envelope_matches_plan(
    p: &BaoCasPlan,
    e: &BaoAttestationEnvelope,
) -> Result<(), BaoCasError> {
    let checks = [
        (e.schema == BAO_ATTESTATION_SCHEMA, "schema"),
        (
            !e.non_claims.is_empty() && e.non_claims.iter().all(|c| !c.trim().is_empty()),
            "non_claims",
        ),
        (!e.signer_key_id.trim().is_empty(), "signer_key_id"),
        (
            e.chunk_bytes == BAO_CHUNK_BYTES && p.chunk_bytes == BAO_CHUNK_BYTES,
            "chunk_bytes",
        ),
        (e.bao_root == p.bao_root, "bao_root"),
        (
            e.total_bytes == p.total_bytes && (1..=MAX_BAO_ARTIFACT_BYTES).contains(&p.total_bytes),
            "total_bytes",
        ),
        (e.plan_digest == p.plan_digest, "plan_digest"),
        (
            p.mantle_store_path.as_ref() == Some(&e.mantle_store_path)
                && e.mantle_store_path.is_mantle_store(),
            "mantle_store_path",
        ),
        (
            e.aspen_lease_ttl_secs == p.aspen_lease_ttl_secs
                && (1..=MAX_ASPEN_LEASE_TTL_SECS).contains(&e.aspen_lease_ttl_secs),
            "aspen_lease_ttl_secs",
        ),
    ];
    for (ok, field) in checks {
        if !ok {
            return Err(BaoCasError::InvalidAttestation(field));
        }
    }
    Ok(())
}
// r[impl kiln2.bao_cas.valence_ed25519_attestation]
pub fn verify_bao_attestation(
    plan: &BaoCasPlan,
    env: &BaoAttestationEnvelope,
    trust_root: &PinnedTrustRoot,
    rev_guard: &RevocationPolicyGuard,
    rev_snap: &RevocationSnapshot,
    now_ms: u64,
) -> Result<Blake3Hex64, BaoCasError> {
    validate_envelope_matches_plan(plan, env)?;
    rev_guard.admit_credential_id(
        rev_snap,
        UnixTime::from_seconds(now_ms / 1_000),
        &env.signer_key_id,
    )?;
    let vk = VerifyingKey::from_bytes(trust_root.as_bytes())
        .map_err(|_| BaoCasError::InvalidTrustRoot)?;
    let sig = decode_sig_hex_64(&env.signature_hex)
        .ok_or(BaoCasError::InvalidAttestation("signature_hex"))?;
    let bytes = canonical_bao_attestation_signing_bytes(plan, &env.signer_key_id);
    vk.verify_strict(&bytes, &Signature::from_bytes(&sig))
        .map_err(|_| BaoCasError::InvalidSignature)?;
    Ok(Blake3Hex64::hash_bytes(&domain_hash_parts(&[
        b"kiln2.bao-attestation-receipt.v1\0",
        &bytes,
        trust_root.as_bytes(),
        &sig,
    ])))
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

        let pin = plan.lease_pin();
        assert!(pin.is_ok());
        if let Ok(pin) = pin {
            assert!(pin.pin_ref.starts_with("blake3:"));
            assert_eq!(pin.retention_class, vocab::CLASS_PUBLIC_ARTIFACT);
            assert!(pin.summary.starts_with("retention pin ref="));
            assert!(!pin.non_claims.is_empty());
        }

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

    #[test]
    fn negative_deny_bao_lease_pin_rejects_ttl_bounds_non_mantle_and_empty_non_claims() {
        let root = Blake3Hex64::hash_bytes(b"lease-pin-negative-deny");
        let valid_claims = vec!["hold does not grant signature authority".to_string()];

        assert_eq!(
            BaoLeasePin::admit(root, None, 0, valid_claims.clone()),
            Err(BaoCasError::InvalidLeaseTtl { ttl_secs: 0 })
        );
        assert_eq!(
            BaoLeasePin::admit(
                root,
                None,
                MAX_ASPEN_LEASE_TTL_SECS + 1,
                valid_claims.clone()
            ),
            Err(BaoCasError::InvalidLeaseTtl {
                ttl_secs: MAX_ASPEN_LEASE_TTL_SECS + 1,
            })
        );
        if let Ok(nix_store) =
            StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-legacy")
        {
            assert_eq!(
                BaoLeasePin::admit(root, Some(nix_store), 60, valid_claims),
                Err(BaoCasError::NonMantleStorePath)
            );
        }
        assert_eq!(
            BaoLeasePin::admit(root, None, 60, Vec::new()),
            Err(BaoCasError::InvalidAttestation("non_claims"))
        );
        assert_eq!(
            BaoLeasePin::admit(root, None, 60, vec!["   ".to_string()]),
            Err(BaoCasError::InvalidAttestation("non_claims"))
        );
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
