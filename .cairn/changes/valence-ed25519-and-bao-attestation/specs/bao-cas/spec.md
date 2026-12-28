## ADDED Requirements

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
