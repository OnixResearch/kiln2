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

### Requirement: Bao-verified cached anti-theater pre-commit execution without cold recompilation

r[kiln2.bao_cas.fast_precommit_antitheater] `checks/octet-anti-theater/test.nu`, `scripts/vein_octet_precommit.nu`, and the `antitheater` gate in `workflows/pre-commit.ncl` MUST execute the Rust `kiln-conformance` `octet_anti_theater` verification harness using a deterministic BLAKE3 input fingerprint (covering `Cargo.lock`, `kiln-conformance` anti-theater sources, `checks/octet-anti-theater/allowlist-ratchet.json`, and `rustc` version) and MUST verify any cached prebuilt binary against its recorded 16 KiB Bao digest before running. On cache miss or digest mismatch, the runner MUST rebuild in an isolated `/tmp` `CARGO_TARGET_DIR` with `CARGO_INCREMENTAL=0`, delete the ephemeral build directory on exit, and still enforce all Octet Bans 1-4 fixtures, all 7 shipped crates, and `.cairn/quality-ratchet.json` zero bug-class ceilings with zero `.py`/`.sh` or POSIX shell glue.

#### Scenario: Warm Bao-verified cache executes anti-theater checks without rebuilding Cargo targets

r[kiln2.bao_cas.fast_precommit_antitheater.accepted]
- GIVEN an unchanged `kiln-conformance` anti-theater input fingerprint and a cached `octet_anti_theater` binary matching its recorded 16 KiB Bao digest
- WHEN `nu checks/octet-anti-theater/test.nu` or the `workflows/pre-commit.ncl` `antitheater` gate runs
- THEN the runner MUST verify the Bao digest, execute the cached harness directly against all negative/positive fixtures and all 7 shipped crates with zero cold `cargo test` compilation, and exit `0` when zero violations exist.

#### Scenario: Tampered cached binary or anti-theater violation fails closed

r[kiln2.bao_cas.fast_precommit_antitheater.rejected]
- GIVEN a cached `octet_anti_theater` binary whose bytes diverge from its recorded 16 KiB Bao digest, or a shipped crate violating any of Octet Bans 1-4 (`BAN1_RULE_ID`–`BAN4_RULE_ID`) or `allowlist-ratchet.json`
- WHEN `nu checks/octet-anti-theater/test.nu` executes
- THEN a tampered cache artifact MUST be rejected and never executed (triggering a fail-closed locked rebuild or error) and any Ban 1-4 or quality-ratchet violation MUST exit non-zero and block commit admission.

### Requirement: Live signed 16 KiB Bao `cas-share` and `cas-pull` workflow execution over `/mantle/store`

r[kiln2.bao_cas.live_cas_share_pull_workflow] `workflows/mantle-cas-bao.ncl`, `workflows/ci-verify.ncl`, and `scripts/mantle_shell.nu` MUST execute live 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) content-addressed artifact sharing via direct non-shell `lattice pre-commit cas-share --no-serve --mantle-store --lease-pin --ttl-secs <ttl> --sign --json` and `lattice pre-commit cas-pull --expected-bao-root <bao_root> --require-signed --json` invocations targeting `/mantle/store/`, enforcing Aspen GC lease TTL bounds (`1..=2_592_000` seconds), mandatory non-empty `non_claims`, `nix_invocations_allowed = 0`, and zero forbidden shell-glue executables while passing `lattice lint --strict` and `lattice sim --all-branches`.

#### Scenario: Valid `/mantle/store` Bao object shares, pulls with Ed25519 verification, and passes strict Lattice simulation

r[kiln2.bao_cas.live_cas_share_pull_workflow.accepted]
- GIVEN a valid `kiln2 cas-plan` output with `chunk_bytes = 16384`, canonical `/mantle/store/` prefix, bounded `aspen_lease_ttl_secs` in `1..=2_592_000`, and non-empty `non_claims`
- WHEN `workflows/mantle-cas-bao.ncl` executes `cas-share` and `cas-pull --require-signed` and is validated with `lattice lint workflows/mantle-cas-bao.ncl --strict` and `lattice sim workflows/mantle-cas-bao.ncl --all-branches`
- THEN `cas-share` MUST emit a signed 16 KiB Bao root with Aspen GC lease pinning, `cas-pull` MUST verify the exact expected Bao root and signature, and strict lint and all-branch simulation MUST exit `0`.

#### Scenario: Unsigned pull, Bao root mismatch, `/nix/store/` path, or shell glue fails closed

r[kiln2.bao_cas.live_cas_share_pull_workflow.rejected]
- GIVEN a `workflows/mantle-cas-bao.ncl` execution or workflow edit specifying an unsigned pull (`--allow-unsigned-pull`), mismatched `--expected-bao-root`, `/nix/store/` store prefix, out-of-range lease TTL (`0` or `> 2_592_000`), or forbidden shell-glue binary (`sh`, `bash`, `python3`)
- WHEN `kiln2 cas-plan`, `lattice pre-commit cas-pull --require-signed`, or `kiln-conformance` workflow verification runs
- THEN transfer and workflow admission MUST fail closed with non-zero exit without ingesting unverified bytes into `/mantle/store/`.

### Requirement: Pure `#![no_std]` Valence Ed25519 Bao attestation gated on `ed25519-dalek 3.0.0` (`RUSTSEC-2026-0620`)

r[kiln2.bao_cas.valence_ed25519_attestation] `kiln-domain::bao_cas` MUST verify cryptographic Valence Ed25519 Bao attestations (`BaoAttestationEnvelope`) over domain-separated Kamacite packed canonical Preserves v2 signing bytes binding `(bao_root, chunk_bytes = 16_384, total_bytes, plan_digest, mantle_store_path, aspen_lease_ttl_secs, signer_key_id)` strictly against an operator-configured, non-deserializable `PinnedTrustRoot` (Octet Anti-Theater Ban 2) and a current verified `RevocationPolicyGuard` snapshot while preserving `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, and mandatory explicit `non_claims`. Cryptographic Ed25519 adoption MUST satisfy the zero-CVE supply-chain gate (`RUSTSEC-2026-0620` cleared by `ed25519-dalek >= 3.0.0` with `default-features = false` and `deny.toml` `ignore = []`, `yanked = "deny"`).

#### Scenario: Valid Ed25519-signed Bao attestation passes `#![no_std]` verification under zero-CVE `ed25519-dalek 3.0.0`

r[kiln2.bao_cas.valence_ed25519_attestation.accepted]
- GIVEN a valid 16 KiB `BaoCasPlan`, a `BaoAttestationEnvelope` signed over canonical Preserves-v2 framing with an `ed25519-dalek >= 3.0.0` key matching an out-of-band `PinnedTrustRoot`, a current verified `RevocationPolicyGuard` admitting the signer key, and non-empty `non_claims`
- WHEN `verify_bao_attestation`, `cargo check -p kiln-domain --no-default-features --locked`, and `cargo deny check advisories` execute
- THEN attestation verification MUST succeed deterministically with `0` CVEs, `0` `deny.toml` ignores, and explicit `non_claims` bounding peer chunk availability.

#### Scenario: Forged signature, Ban 2 payload pubkey, revoked/stale signer, or `RUSTSEC-2026-0620` dependency fails closed

r[kiln2.bao_cas.valence_ed25519_attestation.rejected]
- GIVEN a `BaoAttestationEnvelope` with an invalid signature, tampered `bao_root` or `plan_digest`, a weak or payload-embedded verifying key violating Ban 2, a revoked or stale-snapshot signer in `RevocationPolicyGuard`, empty `non_claims`, or a Cargo graph resolving `RUSTSEC-2026-0620`-affected `ed25519-dalek < 3.0.0` or non-empty `deny.toml` ignores
- WHEN `verify_bao_attestation`, `kiln-conformance::verify_anti_theater_fixtures_and_crates`, or `cargo deny check advisories` executes
- THEN admission MUST fail closed with a typed `BaoCasError` / `RevocationGuardError` / conformance denial without admitting the artifact.

### Requirement: Vermilion Lean 4 Bao attestation proofs and Constitutional TCB approval law

r[kiln2.bao_cas.vermilion_attestation_proofs] `verification/vermilion/BaoAttestation.lean` MUST provide machine-checked Lean 4 proofs establishing 16 KiB Bao chunk-geometry bounds (`BAO_CHUNK_BYTES = 16_384`, `MAX_BAO_ARTIFACT_BYTES`, `MAX_BAO_PLAN_CHUNKS`), overflow-safe partial byte-range chunk-index containment (`offset_bytes`, `length_bytes`), and fail-closed `PinnedTrustRoot` + revocation-currentness attestation admission matching `crates/kiln-domain/src/bao_cas.rs` with zero cross-language schema drift, `0` `sorry`, `0` `admit`, `0` custom `axiom` declarations, and axiom usage restricted strictly to `STRICT_LEAN_AXIOMS` (`propext`, `Classical.choice`, `Quot.sound`). Any change touching `verification/vermilion/` (`CONSTITUTIONAL_TCB_PREFIXES`) or frozen `kiln-domain` TCB files (`CONSTITUTIONAL_TCB_FILES`) MUST satisfy `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban 5 `NegativeDenyReceipt` tests.

#### Scenario: Clean Vermilion Lean 4 proof and Ban 5 negative-DENY receipts satisfy TCB admission

r[kiln2.bao_cas.vermilion_attestation_proofs.accepted]
- GIVEN `verification/vermilion/BaoAttestation.lean` with exact Rust field parity, `0` `sorry`/`admit`/`axiom`, passing `STRICT_LEAN_AXIOMS` audit, passing Ban 5 production-entrypoint `NegativeDenyReceipt` tests, and `TcbApprovalAttestation::HumanWithBan5NegativeDeny`
- WHEN Lean 4 verification, `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift`, and `evaluate_ouroboros_proposal` execute
- THEN Lean verification and schema-drift checks MUST exit `0` and TCB governance checks MUST admit the audited change.

#### Scenario: Sorry/unapproved axiom, schema drift, or missing HumanWithBan5NegativeDeny fails closed

r[kiln2.bao_cas.vermilion_attestation_proofs.rejected]
- GIVEN a Lean file containing `sorry`, `admit`, or an axiom outside `STRICT_LEAN_AXIOMS`, a field name mismatch against `crates/kiln-domain/src/bao_cas.rs`, or a TCB modification lacking `TcbApprovalAttestation::HumanWithBan5NegativeDeny` or a passing Ban 5 `NegativeDenyReceipt`
- WHEN Lean verification, `vein --check-schema-drift --fail-on-schema-drift`, `evaluate_merge_gate`, or `evaluate_ouroboros_proposal` executes
- THEN the gate MUST fail closed (`HumanApprovalRequired` or rejected verdict) without admitting the change.

### Requirement: Aspen Liquid Compute capacity-aware placement and cgroup v2 reservation model

r[kiln2.bao_cas.aspen_liquid_compute_placement] `deploy/` Mantle-native Nickel manifests (`deploy/aspen-compute-capacity.ncl`, `deploy/kiln2-shadow.ncl`), `workflows/` Lattice DAGs (`workflows/host-drain-evacuate.ncl`, `workflows/cairn-self-build.ncl`), and `scripts/` pure-Nushell orchestration (`scripts/aspen_compute_placement.nu`, `scripts/cairn_self_build.nu`) MUST integrate Aspen's Liquid Compute capacity offers and cgroup v2 reservation model (`molten-compute-capacity` / `aspen-compute-agent.service`) so host drain placement and autonomous self-build dispatch target live verified host compute capacity (valid CPU/memory/storage headroom, active cgroup v2 delegation, bounded lease TTL, and non-cordoned host eligibility) instead of static host lists. Every manifest, workflow, and script MUST enforce `nix_invocations_allowed = 0`, canonical `/mantle/store` store prefix, zero POSIX/Python shell glue (`sh`, `bash`, `python`, `python3`), zero hardcoded host paths, mandatory non-empty `non_claims`, and zero weakening of `kiln2` workspace ceilings (`<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `deny.toml` `ignore = []`).

#### Scenario: Live verified Liquid Compute offer admits bounded cgroup v2 placement for drain and self-build workflows

r[kiln2.bao_cas.aspen_liquid_compute_placement.accepted]
- GIVEN valid Mantle-native manifests (`deploy/aspen-compute-capacity.ncl`, `deploy/kiln2-shadow.ncl` with `nix_invocations_allowed = 0` and non-empty `non_claims`) and live `aspen-compute-agent.service` capacity offers reporting sufficient CPU/memory/storage headroom, active cgroup v2 delegation, and a fresh bounded reservation TTL on an eligible non-cordoned host
- WHEN `scripts/aspen_compute_placement.nu` selects a placement target and `workflows/host-drain-evacuate.ncl` and `workflows/cairn-self-build.ncl` are validated with `mantle eval --no-cache`, `lattice lint --strict`, and `lattice sim --all-branches`
- THEN placement MUST bind the verified host capacity offer and cgroup v2 reservation lease with explicit `non_claims`, zero static-host override, zero Nix invocations, and zero shell-glue findings.

#### Scenario: Stale or insufficient capacity offer, missing cgroup v2 delegation, static host fallback, or Nix/POSIX glue fails closed

r[kiln2.bao_cas.aspen_liquid_compute_placement.rejected]
- GIVEN an expired or under-provisioned `aspen-compute-agent.service` capacity offer, unavailable cgroup v2 delegation, out-of-range reservation TTL, an attempt to fall back to an unverified static host list, missing `non_claims`, a hardcoded host path, or any `nix` / `sh` / `bash` / `python3` invocation
- WHEN `mantle eval --no-cache`, `scripts/aspen_compute_placement.nu`, or `lattice lint --strict` executes
- THEN placement and validation MUST fail closed with non-zero exit without dispatching a host drain evacuation or autonomous self-build.

### Requirement: Aspen native Iroh QUIC DAG sync and CoW VCS replication with 16 KiB Bao verification into `/mantle/store/`

r[kiln2.bao_cas.aspen_dag_sync_and_vcs_replication] `scripts/` (`scripts/aspen_dag_sync.nu`, `scripts/mantle_cas_bao.nu`, `scripts/mantle_adopt_kiln2.nu`) and `workflows/mantle-cas-bao.ncl` MUST replace ad-hoc `scp` binary and workspace transfer with Aspen's native content-addressed DAG and copy-on-write VCS replication (`molten-dag-sync`, `molten-artifacts`, `aspen-vcs-gateway.service`) over Iroh QUIC with fixed 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) root verification, mandatory Ed25519 signature verification, bounded Aspen GC lease pinning (`1..=2_592_000` seconds), and fail-closed digest pinning targeting strictly `/mantle/store/`. Replication workflows and scripts MUST contain zero `scp` invocations, zero POSIX/Python shell glue, zero Nix (`nix_invocations_allowed = 0`), zero hardcoded host paths, mandatory non-empty `non_claims`, and zero weakening of `deny.toml` (`ignore = []`, `0` CVEs) or workspace crate/LOC ceilings.

#### Scenario: Signed Iroh QUIC DAG and CoW VCS replication verifies 16 KiB Bao root and pins digest into `/mantle/store/`

r[kiln2.bao_cas.aspen_dag_sync_and_vcs_replication.accepted]
- GIVEN a binary or CoW workspace artifact published via `molten-dag-sync` / `molten-artifacts` / `aspen-vcs-gateway.service` with a valid 64-hex 16 KiB Bao root (`chunk_bytes = 16_384`), valid Ed25519 signature against a pinned trust root, bounded Aspen GC lease TTL (`1..=2_592_000` seconds), canonical `/mantle/store/` target prefix, and non-empty `non_claims`
- WHEN `scripts/aspen_dag_sync.nu` and `workflows/mantle-cas-bao.ncl` execute replication and pass `lattice lint --strict` and `lattice sim --all-branches`
- THEN replication MUST verify the 16 KiB Bao root and signature over Iroh QUIC, pin the verified object digest into `/mantle/store/`, emit a deterministic receipt with non-empty `non_claims`, and execute with zero `scp` or Nix invocations.

#### Scenario: Bao root mismatch, unsigned artifact, `/nix/store/` target, ad-hoc `scp`, or hardcoded host path fails closed

r[kiln2.bao_cas.aspen_dag_sync_and_vcs_replication.rejected]
- GIVEN a replicated DAG or VCS payload whose bytes diverge from its pinned 16 KiB Bao root, lacks a valid Ed25519 signature, targets `/nix/store/` or an arbitrary non-`/mantle/store/` path, exceeds Aspen GC lease TTL bounds, omits `non_claims`, embeds a hardcoded host path, or attempts an ad-hoc `scp` / `bash` / `python3` transfer
- WHEN `scripts/aspen_dag_sync.nu`, `scripts/mantle_cas_bao.nu`, or `workflows/mantle-cas-bao.ncl` validation runs
- THEN replication MUST fail closed with non-zero exit without materializing unverified bytes into `/mantle/store/`.

### Requirement: Proof-carrying speculative merge-train short-circuiting with fail-closed 16 KiB Bao + Ed25519 verification

r[kiln2.bao_cas.proof_carrying_merge_short_circuit] `crates/kiln-domain/src/merge_train.rs` and `workflows/ci-verify.ncl` (bound to `contracts/ouroboros-contracts.ncl`) MUST admit 16 KiB Bao-verified (`BAO_CHUNK_BYTES = 16_384`), Ed25519-signed `Valence` + `lattice pre-commit proof-attest` proof bundles keyed to exact non-placeholder BLAKE3 subtree digests (`Blake3Hex64::parse_non_placeholder_wire`) to short-circuit already-proven crates and checks in speculative batched merge trains. Every proof bundle MUST verify fail closed against an out-of-band `PinnedTrustRoot` (`ed25519-dalek >= 3.0.0`) and `RevocationPolicyGuard` (`RevocationSnapshot`), MUST preserve non-bypassable Ban 5 `SECURITY_GATE_FILES` negative-DENY and `STRICT_LEAN_AXIOMS` checks, MUST emit mandatory non-empty `non_claims`, and MUST enforce `TcbApprovalAttestation::HumanWithBan5NegativeDeny` for any edit touching frozen `crates/kiln-domain/src/merge_train.rs` (`CONSTITUTIONAL_TCB_FILES`). Implementation MUST uphold `#![no_std]` + `alloc` on `kiln-domain`/`kiln-aspen-actors`, `--pure-core` on 4/7 crates, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, Mantle-only builds, zero Python/POSIX shell glue, and zero hardcoded host paths.

#### Scenario: Verified 16 KiB Bao + Ed25519 proof bundle short-circuits proven crates in a speculative merge train

r[kiln2.bao_cas.proof_carrying_merge_short_circuit.accepted]
- GIVEN a speculative merge-train candidate carrying a 16 KiB Bao-verified, Ed25519-signed `Valence` + `lattice pre-commit proof-attest` proof bundle whose non-placeholder BLAKE3 subtree digest (`Blake3Hex64::parse_non_placeholder_wire`) exactly matches the candidate's unchanged crate/check inputs under an unrevoked `PinnedTrustRoot`, with `TcbApprovalAttestation::HumanWithBan5NegativeDeny` attested for any edit to `crates/kiln-domain/src/merge_train.rs`
- WHEN `kiln-domain::merge_train` evaluates short-circuit admission under `cargo check -p kiln-domain --no-default-features --locked` and `workflows/ci-verify.ncl` runs under `lattice lint --strict`
- THEN proven crates and checks MUST be short-circuited deterministically with a content-addressed BLAKE3 verdict carrying mandatory non-empty `non_claims`, while untouched Ban 5 and Lean axiom gates remain enforced and `cargo-octet guard --pure-core` exits with `0` findings.

#### Scenario: Subtree digest, placeholder digest, trust-root, revocation, or TCB-freeze mismatch fails closed

r[kiln2.bao_cas.proof_carrying_merge_short_circuit.rejected]
- GIVEN a merge-train proof bundle with a mismatched subtree BLAKE3 digest, a synthetic repeated-hex placeholder digest, a tampered 16 KiB Bao root, an invalid Ed25519 signature, an untrusted or weak `PinnedTrustRoot`, a revoked signer key in `RevocationSnapshot`, a stale revocation view, or an edit to `crates/kiln-domain/src/merge_train.rs` lacking `TcbApprovalAttestation::HumanWithBan5NegativeDeny`
- WHEN `kiln-domain::merge_train` or `workflows/ci-verify.ncl` evaluates proof-bundle admission
- THEN short-circuit admission MUST fail closed with a typed denial (refusing to skip any unverified crate or check and refusing TCB merge without `HumanWithBan5NegativeDeny`), emitting mandatory non-empty `non_claims`.

### Requirement: Fleet-wide Mantle Rust CA sharing over Iroh P2P with bounded Bao/CAS lease pinning

r[kiln2.bao_cas.fleet_mantle_rust_ca_sharing] `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` (both bound to `contracts/ouroboros-contracts.ncl`) MUST wire fleet-wide Mantle Rust content-addressed sharing (`mantle-rust-cache` combined with Iroh P2P `mantle share` and `mantle pull` targeting canonical `/mantle/store/` paths) with 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) root verification, non-placeholder BLAKE3 digests (`Blake3Hex64::parse_non_placeholder_wire` / `NonPlaceholderHex64`), bounded Aspen Bao/CAS lease pinning (`1..=2_592_000` seconds via `molten-retention-core`), and mandatory non-empty `non_claims`. Every workflow and supporting manifest MUST guarantee `nix_invocations_allowed = 0`, zero `/nix/store/` paths, zero hardcoded host paths, zero Python/POSIX shell glue, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, and `0` Octet/Vein findings.

#### Scenario: Contract-bound workflows share and pull 16 KiB Bao-verified Mantle Rust CA artifacts over Iroh P2P with bounded leases

r[kiln2.bao_cas.fleet_mantle_rust_ca_sharing.accepted]
- GIVEN `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` bound to `contracts/ouroboros-contracts.ncl` configuring `mantle-rust-cache` and Iroh P2P `mantle share` / `mantle pull` targeting `/mantle/store/` with a valid 16 KiB Bao root, non-placeholder BLAKE3 digest, bounded Aspen lease TTL (`1..=2_592_000` seconds), `nix_invocations_allowed = 0`, and non-empty `non_claims`
- WHEN `lattice pre-commit nickel-check --eval`, `lattice lint --strict`, `lattice sim --all-branches`, `cargo deny check advisories`, and `cargo deny check bans` run
- THEN both workflows MUST validate and simulate cleanly with `0` Nix invocations, `0` CVEs, `0` `deny.toml` ignores, `0` Octet/Vein findings, and verified `/mantle/store/` CA sharing envelopes.

#### Scenario: Nix invocation, non-Mantle store path, unbounded lease TTL, placeholder digest, or shell glue fails closed

r[kiln2.bao_cas.fleet_mantle_rust_ca_sharing.rejected]
- GIVEN a workflow command in `workflows/mantle-cas-bao.ncl` or `workflows/ouroboros-bootstrap.ncl` that invokes Nix (`nix_invocations_allowed > 0`), targets `/nix/store/` or a hardcoded host path, supplies a synthetic repeated-hex placeholder digest, requests an Aspen Bao/CAS lease TTL of `0` or exceeding `2_592_000` seconds, introduces an ignored CVE in `deny.toml`, or invokes forbidden Python/POSIX shell glue
- WHEN `contracts/ouroboros-contracts.ncl`, `lattice lint --strict`, `kiln-domain::bao_cas`, or `cargo deny` evaluates the workflow and workspace
- THEN evaluation MUST fail closed rejecting the offending workflow, store path, lease TTL, or advisory violation before any artifact pull or bootstrap promotion occurs.
