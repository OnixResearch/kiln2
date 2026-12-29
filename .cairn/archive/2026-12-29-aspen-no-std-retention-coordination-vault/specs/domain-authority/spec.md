## ADDED Requirements

### Requirement: Pure `#![no_std]` Aspen retention and coordination delegation in `kiln-domain`

r[kiln2.domain_authority.aspen_retention_and_coordination_delegation] `kiln-domain::bao_cas` MUST delegate GC lease-pinning (`BaoLeasePin`) hold validation, bounded TTL enforcement (`1..=MAX_ASPEN_LEASE_TTL_SECS`), and canonical retention digesting to Aspen's `#![no_std]` `molten-retention-core` (`holds`, `guard`, `vocab`, `digest`), and `kiln-domain::claims` MUST delegate fencing-token monotonicity, logical-time lease-expiry chronology, and coordination field checks to Aspen's `#![no_std]` `molten-coordination-core` (`chronology`, `checks`, fencing tokens). Delegation MUST achieve net subtractive shipped production LOC compression within the `<= 12_000` workspace LOC ceiling and `<= 8` workspace crates limit while preserving `#![no_std]` + `alloc`, `--pure-core` isolation (4/7 pure-core crates), `#![forbid(unsafe_code)]`, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), `0` Octet/Vein findings, Mantle-only `/mantle/store/` store paths, and mandatory non-empty `non_claims`.

#### Scenario: Valid Bao GC lease pin and coordination-fenced claim lifecycle succeed in `#![no_std]`

r[kiln2.domain_authority.aspen_retention_and_coordination_delegation.accepted]
- GIVEN a valid 16 KiB `BaoCasObjectSpec` targeting `/mantle/store/` with a bounded `BaoLeasePin` TTL (`1..=MAX_ASPEN_LEASE_TTL_SECS`) and non-empty `non_claims`, alongside a non-overlapping `ClaimRequest` evaluated at a valid logical timestamp with monotonic fencing token progression
- WHEN `plan_bao_cas_object` delegates retention hold/digest admission to `molten-retention-core` and `ClaimRegistry` delegates chronology, field checks, and fencing progression to `molten-coordination-core` under `cargo check -p kiln-domain --no-default-features --locked`
- THEN `BaoCasPlan` MUST emit a canonical `molten-retention-core` pin digest with non-empty `non_claims`, `ClaimRegistry` MUST advance fencing tokens strictly monotonically and expire leases deterministically by logical chronology, and shipped production LOC in `crates/kiln-domain` MUST decrease net-negatively with `0` CVEs, `0` `deny.toml` ignores, and `0` Octet/Vein findings.

#### Scenario: Out-of-bounds retention hold, non-Mantle store path, stale fence, or expired lease fails closed

r[kiln2.domain_authority.aspen_retention_and_coordination_delegation.rejected]
- GIVEN a `BaoLeasePin` with zero or above-cap TTL, a non-`/mantle/store/` prefix, or empty `non_claims`, OR a `ClaimRegistry` renewal/transfer/release carrying a stale fencing token, regressed/expired logical clock sample, invalid coordination field, or cap breach (`> MAX_CLAIMS_PER_HOLDER`)
- WHEN `molten-retention-core` guard admission or `molten-coordination-core` chronology/fencing validation executes inside `kiln-domain`
- THEN the operation MUST fail closed with a typed `BaoCasError` or `ClaimError` without mutating existing pins, leases, or fencing tokens.

### Requirement: Pure `#![no_std]` Aspen vault catalog and CVE-gated evidence-proof port boundary with TCB freeze enforcement

r[kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation] `kiln-domain::authority` and `kiln-domain::capabilities` MUST directly adopt Aspen's `#![no_std]` `molten-vault-core` (`SecretCatalog`) pending `0`-CVE verification of its `aes-gcm` transitive dependency, guaranteeing zero plaintext secret retention in replicated catalog state, `Debug` formatting, error diagnostics, or serialized receipts. `kiln-domain::ouroboros` and `kiln-domain::rsi` MUST unify verdict attestation digests, hash-chain lineage, Rising-Tide provenance checks, and proof-trace verification behind a zero-CVE pure `#![no_std]` evidence-receipt trait/port boundary with mandatory non-empty `non_claims`, while direct Cargo linkage of `molten-evidence-proof-core` MUST remain gated at compile time by `deny.toml` `[bans]` (`ed25519-dalek >= 3.0.0`, `curve25519-dalek >= 5.0.0`) because upstream `aspen` currently pins `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`), until upstream `aspen` upgrades `molten-evidence-proof-core` to `ed25519-dalek 3.0.0`. Any edit to frozen `CONSTITUTIONAL_TCB_FILES` (`capabilities.rs`, `claims.rs`, `authority.rs`, `ouroboros.rs`, `rsi.rs`) MUST satisfy `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban 5 negative-DENY proofs while upholding `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs / `0` `deny.toml` ignores, `cargo deny check bans` enforcement, and `0` Octet/Vein findings.

#### Scenario: Non-revoked vault lease and zero-CVE evidence-receipt port pass with zero plaintext retention and valid TCB attestation

r[kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation.accepted]
- GIVEN a non-revoked credential scope admitted by `molten-vault-core::SecretCatalog` (with `aes-gcm` verified at `0` CVEs) and a current verified `RevocationPolicyGuard` snapshot, an Ouroboros or RSI candidate evaluated through the zero-CVE `#![no_std]` evidence-receipt trait/port boundary with valid attestation lineage, proof traces, and non-empty `non_claims` while `deny.toml` `[bans]` gates `ed25519-dalek >= 3.0.0` and `curve25519-dalek >= 5.0.0`, and `TcbApprovalAttestation::HumanWithBan5NegativeDeny` when any frozen `CONSTITUTIONAL_TCB_FILES` path is modified
- WHEN `kiln-domain::{authority,capabilities,ouroboros,rsi}` evaluates admission, runs `cargo deny check advisories` and `cargo deny check bans`, and formats `Debug` and serialized JSON receipts
- THEN admission MUST succeed with deterministic evidence-receipt digests and non-empty `non_claims`, `Debug` and serialized outputs MUST contain zero secret plaintext, `cargo deny check bans` MUST pass with `RUSTSEC-2026-0620` blocked at compile time, and TCB freeze verification MUST admit the audited change.

#### Scenario: Revoked vault principal, plaintext leakage, tampered evidence lineage, banned vulnerable `ed25519-dalek`, missing `non_claims`, or unapproved TCB edit fails closed

r[kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation.rejected]
- GIVEN a revoked principal or stale revocation snapshot in `SecretCatalog`, an Ouroboros or RSI evidence bundle with broken evidence-receipt port lineage or invalid proof trace, empty `non_claims`, an attempt to directly link `molten-evidence-proof-core` while upstream pins `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`), OR an edit touching any frozen `CONSTITUTIONAL_TCB_FILES` path under `TcbApprovalAttestation::None` or `TcbApprovalAttestation::HumanOnly`
- WHEN `kiln-domain::{authority,capabilities,ouroboros,rsi}` evaluates the request or `cargo deny check bans` audits the dependency graph
- THEN admission MUST fail closed (`CredentialRevoked`, `SnapshotNotCurrent`, `Rejected`, `HumanApprovalRequired`, or compile-time `cargo deny check bans` rejection) without emitting plaintext secrets or admitting the unapproved or vulnerable change.
