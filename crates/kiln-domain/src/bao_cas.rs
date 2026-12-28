//! Pure `#![no_std]` 16 KiB Bao verified-streaming & Mantle CA Store planning kernel.
//!
//! Backed directly by `artifact-transfer-core` for explicit chunk geometry and tagged BLAKE3
//! digest identity, binding every artifact/receipt bundle to:
//! - 16 KiB Bao chunk geometry (`BAO_CHUNK_BYTES = 16_384`)
//! - Optional `/mantle/store/...` [`StorePath`] and Aspen `mantle-coord lease-pin` TTL bounds
//! - Fail-closed byte-range pull validation (rejecting empty, overflowing, or out-of-bounds pulls)
//! - Explicit non-empty `non_claims` on every emitted [`BaoCasPlan`].

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use artifact_transfer_core::{
    ChunkingAlgorithm, DigestAlgorithm, EmptyArtifactPolicy, GeometryError, GeometryLimits,
    TaggedDigest, validate_geometry,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::{Blake3Hex64, StorePath};

/// Canonical schema identifier for Bao + Mantle CA Store plans.
pub const BAO_CAS_PLAN_SCHEMA: &str = "kiln2.bao-cas-plan.v1";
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

/// Typed fail-closed error for Bao/CAS geometry and range validation.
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
}

fn format_geometry_error(err: GeometryError) -> BaoCasError {
    BaoCasError::InvalidGeometry(format!("{err}"))
}

fn build_fixed_chunk_lengths(total_bytes: u64) -> Result<Vec<u64>, BaoCasError> {
    if total_bytes == 0 || total_bytes > MAX_BAO_ARTIFACT_BYTES {
        return Err(BaoCasError::InvalidGeometry(format!(
            "total_bytes ({total_bytes}) must be in 1..={MAX_BAO_ARTIFACT_BYTES}"
        )));
    }
    let full_chunks = total_bytes / BAO_CHUNK_BYTES;
    let rem = total_bytes % BAO_CHUNK_BYTES;
    let total_chunks_u64 = full_chunks.saturating_add(u64::from(rem > 0));
    let total_chunks = usize::try_from(total_chunks_u64).map_err(|_| {
        BaoCasError::InvalidGeometry("chunk count exceeds platform usize".to_string())
    })?;
    if total_chunks > MAX_BAO_PLAN_CHUNKS {
        return Err(BaoCasError::InvalidGeometry(format!(
            "chunk count {total_chunks} exceeds max {MAX_BAO_PLAN_CHUNKS}"
        )));
    }
    let full_chunks_usize = usize::try_from(full_chunks).map_err(|_| {
        BaoCasError::InvalidGeometry("full chunk count exceeds platform usize".to_string())
    })?;
    let mut lengths = Vec::with_capacity(total_chunks);
    lengths.resize(full_chunks_usize, BAO_CHUNK_BYTES);
    if rem > 0 {
        lengths.push(rem);
    }
    Ok(lengths)
}

fn default_bao_non_claims() -> Vec<String> {
    vec![
        "Bao chunk geometry validation does not prove network availability of peer blobs"
            .to_string(),
        "Mantle CA store ingest plan does not substitute for Ed25519 signature verification"
            .to_string(),
    ]
}

fn build_cas_argvs(spec: &BaoCasObjectSpec, source: &str) -> (Vec<String>, Vec<String>) {
    let share_argv = vec![
        "lattice".to_string(),
        "pre-commit".to_string(),
        "cas-share".to_string(),
        "--no-serve".to_string(),
        "--mantle-store".to_string(),
        "--lease-pin".to_string(),
        "--ttl-secs".to_string(),
        spec.aspen_lease_ttl_secs.to_string(),
        "--sign".to_string(),
        "--json".to_string(),
    ];
    let mut pull_argv = vec![
        "lattice".to_string(),
        "pre-commit".to_string(),
        "cas-pull".to_string(),
        "--expected-bao-root".to_string(),
        spec.bao_root.to_hex(),
    ];
    if spec.require_signed_pull {
        pull_argv.push("--require-signed".to_string());
    }
    pull_argv.push("--json".to_string());
    pull_argv.push(source.to_string());
    (share_argv, pull_argv)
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
    .map_err(format_geometry_error)?;

    let final_chunk_bytes = validated
        .ranges
        .last()
        .map_or(0, |range| range.length_bytes);
    let (share_argv, pull_argv) = build_cas_argvs(spec, source);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.bao-cas-plan.v1\0");
    hasher.update(tagged.as_bytes());
    hasher.update(&validated.total_bytes.to_le_bytes());
    hasher.update(&spec.aspen_lease_ttl_secs.to_le_bytes());
    hasher.update(&[u8::from(spec.require_signed_pull)]);
    let plan_digest = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());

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
        non_claims: default_bao_non_claims(),
    })
}

// r[impl kiln2.bao_cas.verified_range_pull]
/// Validate a partial Bao verified-streaming byte range request against a [`BaoCasPlan`]
/// and return the `(start_chunk, end_chunk_inclusive)` indices required for verification.
pub fn validate_bao_range_pull(
    plan: &BaoCasPlan,
    range: BaoRangeRequest,
) -> Result<(usize, usize), BaoCasError> {
    if range.length_bytes == 0 {
        return Err(BaoCasError::EmptyRangePull);
    }
    let Some(end_exclusive) = range.offset_bytes.checked_add(range.length_bytes) else {
        return Err(BaoCasError::RangeOutOfBounds {
            offset: range.offset_bytes,
            len: range.length_bytes,
            total: plan.total_bytes,
        });
    };
    if end_exclusive > plan.total_bytes {
        return Err(BaoCasError::RangeOutOfBounds {
            offset: range.offset_bytes,
            len: range.length_bytes,
            total: plan.total_bytes,
        });
    }
    let start_chunk = usize::try_from(range.offset_bytes / BAO_CHUNK_BYTES).map_err(|_| {
        BaoCasError::InvalidGeometry("start chunk exceeds platform usize".to_string())
    })?;
    let end_chunk = usize::try_from((end_exclusive - 1) / BAO_CHUNK_BYTES).map_err(|_| {
        BaoCasError::InvalidGeometry("end chunk exceeds platform usize".to_string())
    })?;
    Ok((start_chunk, end_chunk))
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
}
