# Bao CAS Specification

## Purpose

Defines the `bao-cas` capability for `OnixResearch/kiln2`: pure `#![no_std]` 16 KiB Bao verified-streaming chunk geometry backed by `artifact-transfer-core`, fail-closed partial byte-range pull validation, `/mantle/store/` content-addressed store ingest with Aspen GC lease-pinning TTL bounds, and mandatory explicit `non_claims`.

## Requirements

### Requirement: 16 KiB Bao chunk geometry validated by artifact-transfer-core

r[kiln2.bao_cas.chunk_geometry] `kiln-domain::bao_cas::plan_bao_cas_object` MUST validate every artifact against `artifact_transfer_core::validate_geometry` using fixed `BAO_CHUNK_BYTES = 16_384` (16 KiB) chunk groups, a tagged BLAKE3 root digest (`DigestAlgorithm::Blake3`), `EmptyArtifactPolicy::Reject`, `MAX_BAO_ARTIFACT_BYTES = 4_294_967_296` (4 GiB), and `MAX_BAO_PLAN_CHUNKS = 65_536`. Valid artifacts MUST yield a deterministic content-addressed `BaoCasPlan` (`kiln2.bao-cas-plan.v1`) recording exact `chunk_bytes`, `total_bytes`, `chunk_count`, `final_chunk_bytes`, and `plan_digest`.

#### Scenario: Valid multi-chunk artifact emits exact 16 KiB geometry and deterministic plan digest

r[kiln2.bao_cas.chunk_geometry.accepted]
- GIVEN a `BaoCasObjectSpec` with a valid 64-hex BLAKE3 `bao_root`, `total_bytes = 33_280` (`16_384 * 2 + 512`), a valid TTL, and a clean non-empty `pull_source`
- WHEN `plan_bao_cas_object` validates the object through `artifact_transfer_core::validate_geometry`
- THEN the returned `BaoCasPlan` MUST record `chunk_bytes = 16_384`, `chunk_count = 3`, `final_chunk_bytes = 512`, and a deterministic BLAKE3 `plan_digest`.

#### Scenario: Empty, oversized, or malformed-source artifact fails geometry validation closed

r[kiln2.bao_cas.chunk_geometry.rejected]
- GIVEN a `BaoCasObjectSpec` with `total_bytes = 0`, `total_bytes` exceeding `MAX_BAO_ARTIFACT_BYTES` or `MAX_BAO_PLAN_CHUNKS * 16_384`, or an empty or control-character-containing `pull_source`
- WHEN `plan_bao_cas_object` runs
- THEN planning MUST fail closed with `BaoCasError::InvalidGeometry` or `BaoCasError::InvalidPullSource`
- AND no `BaoCasPlan` MAY be emitted.

### Requirement: Verified partial byte-range pulls fail closed on empty or out-of-bounds ranges

r[kiln2.bao_cas.verified_range_pull] `kiln-domain::bao_cas::validate_bao_range_pull` MUST validate every partial `BaoRangeRequest` (`offset_bytes`, `length_bytes`) against `BaoCasPlan.total_bytes` using overflow-checked addition (`checked_add`), returning the exact inclusive `(start_chunk, end_chunk)` 16 KiB chunk span required for Bao Merkle verification and failing closed on empty (`length_bytes == 0`), `u64`-overflowing, or out-of-bounds (`offset_bytes + length_bytes > total_bytes`) ranges.

#### Scenario: Valid cross-boundary partial pull resolves exact inclusive 16 KiB chunk indices

r[kiln2.bao_cas.verified_range_pull.accepted]
- GIVEN an admitted `BaoCasPlan` with `total_bytes = 33_280` and a `BaoRangeRequest` starting at `offset_bytes = 16_320` with `length_bytes = 128`
- WHEN `validate_bao_range_pull` evaluates the range
- THEN it MUST return `Ok((0, 1))`, identifying the exact inclusive 16 KiB Bao chunks needed to verify the slice.

#### Scenario: Empty, overflowing, or out-of-bounds range pull is rejected fail closed

r[kiln2.bao_cas.verified_range_pull.rejected]
- GIVEN an admitted `BaoCasPlan` and a `BaoRangeRequest` with `length_bytes = 0`, `offset_bytes + length_bytes` overflowing `u64`, or `offset_bytes + length_bytes > total_bytes`
- WHEN `validate_bao_range_pull` runs
- THEN it MUST fail closed with `BaoCasError::EmptyRangePull` or `BaoCasError::RangeOutOfBounds`.

### Requirement: Mantle CA store ingest and Aspen GC lease-pinning TTL bounds

r[kiln2.bao_cas.mantle_store_and_lease_pin] Every `BaoCasObjectSpec` specifying `mantle_store_path` MUST use the canonical `/mantle/store/` store prefix (`StorePath::is_mantle_store()`) and MUST reject `/nix/store/` or arbitrary prefixes fail closed. Every `BaoCasObjectSpec` MUST enforce `aspen_lease_ttl_secs` strictly within `1..=MAX_ASPEN_LEASE_TTL_SECS` (`2_592_000` seconds / 30 days, default `DEFAULT_ASPEN_LEASE_TTL_SECS = 86_400`). Emitted plans MUST construct direct non-shell command argvs targeting `lattice pre-commit cas-share --no-serve --mantle-store --lease-pin --ttl-secs <ttl> --sign --json` and `lattice pre-commit cas-pull --expected-bao-root <bao_root> [--require-signed] --json <source>`.

#### Scenario: Canonical Mantle store path and bounded TTL emit cas-share and cas-pull argvs

r[kiln2.bao_cas.mantle_store_and_lease_pin.accepted]
- GIVEN a `BaoCasObjectSpec` with `mantle_store_path = Some("/mantle/store/<digest>-<name>")`, `aspen_lease_ttl_secs = 86_400`, and `require_signed_pull = true`
- WHEN `plan_bao_cas_object` builds the plan
- THEN `lattice_cas_share_argv` MUST include `lattice`, `pre-commit`, `cas-share`, `--mantle-store`, `--lease-pin`, `--ttl-secs`, `86400`, and `--sign`
- AND `lattice_cas_pull_argv` MUST include `--expected-bao-root` and `--require-signed`.

#### Scenario: Non-Mantle store path or out-of-range Aspen lease TTL fails closed

r[kiln2.bao_cas.mantle_store_and_lease_pin.rejected]
- GIVEN a `BaoCasObjectSpec` supplying a `/nix/store/...` path, `aspen_lease_ttl_secs = 0`, or `aspen_lease_ttl_secs > MAX_ASPEN_LEASE_TTL_SECS`
- WHEN `plan_bao_cas_object` validates the request
- THEN it MUST fail closed with `BaoCasError::NonMantleStorePath` or `BaoCasError::InvalidLeaseTtl`.

### Requirement: Mandatory explicit non_claims on every Bao CAS plan

r[kiln2.bao_cas.non_claims] Every `BaoCasPlan` emitted by `plan_bao_cas_object` MUST contain non-empty explicit `non_claims` declaring that local 16 KiB Bao chunk geometry validation does not prove network availability of peer blobs and that a Mantle CA store ingest plan does not substitute for Ed25519 signature verification.

#### Scenario: Emitted BaoCasPlan carries mandatory non-empty non_claims

r[kiln2.bao_cas.non_claims.accepted]
- GIVEN any valid `BaoCasObjectSpec` and `pull_source`
- WHEN `plan_bao_cas_object` returns `Ok(plan)`
- THEN `plan.non_claims` MUST be non-empty and every entry MUST be non-whitespace text bounding peer availability and signature claims.

#### Scenario: Bao geometry plan does not over-claim availability or cryptographic signing

r[kiln2.bao_cas.non_claims.rejected]
- GIVEN a `BaoCasPlan` produced purely in `#![no_std]` planning code without live peer transfer or Ed25519 verification
- WHEN downstream consumers inspect `plan.non_claims`
- THEN the plan MUST explicitly disclaim peer availability and Ed25519 signature verification rather than implying either was proven.
