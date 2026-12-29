## Why

`crates/kiln-domain` currently carries ~3,520 shipped lines across `bao_cas.rs`, `claims.rs`, `authority.rs`, `capabilities.rs`, `ouroboros.rs`, and `rsi.rs` that hand-maintain GC lease-pinning guards, claim fencing/expiry chronology, secret-catalog revocation semantics, and evidence-receipt hash chaining already implemented in Aspen's audited `#![no_std]` + `alloc` kernel crates (`molten-retention-core`, `molten-coordination-core`, `molten-vault-core`, and `molten-evidence-proof-core`). Maintaining parallel hand-rolled logic inside `kiln-domain` inflates shipped production LOC against the `<= 12_000` ceiling and increases semantic drift risk between `kiln2` domain types and Aspen's canonical runtime kernels.

Delegating these four pure-core subdomains inside `crates/kiln-domain` to Aspen's `#![no_std]` kernels delivers net subtractive LOC compression while preserving `#![no_std]` + `alloc`, `--pure-core` isolation across 4/7 crates, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `0` CVEs / `0` `deny.toml` ignores (`ignore = []`), `0` Octet/Vein findings, mandatory non-empty `non_claims`, and strict Constitutional TCB freeze governance (`TcbApprovalAttestation::HumanWithBan5NegativeDeny`) for every frozen `kiln-domain` TCB module.

## What Changes

- Delegate `kiln-domain::bao_cas` GC lease pinning (`BaoLeasePin`, TTL bounds, hold validation, and canonical retention digests) to Aspen's `#![no_std]` `molten-retention-core` (`holds`, `guard`, `vocab`, `digest`), preserving 16 KiB Bao chunk geometry (`BAO_CHUNK_BYTES = 16_384`), `/mantle/store/` prefix validation, and mandatory non-empty `non_claims` while reclaiming duplicate retention-guard code.
- Delegate `kiln-domain::claims` fencing token monotonicity, lease-expiry chronology, and coordination field checks to Aspen's `#![no_std]` `molten-coordination-core` (`chronology`, `checks`, fencing tokens), preserving all `ClaimRegistry` exclusivity laws (`MAX_CLAIMS_PER_HOLDER = 6`, `MAX_WHOLE_REPO_LEASE_MS = 1_200_000`, `MAX_WHOLE_REPO_RENEWALS = 1`, `MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL = 3`, `MAX_NARROW_LEASE_MS = 14_400_000`, and atomic `transfer_host`).
- Delegate `kiln-domain::authority` and `kiln-domain::capabilities` secret-lease/revocation catalog semantics to Aspen's `#![no_std]` `molten-vault-core` (`SecretCatalog`, zero-plaintext retention in `Debug` output and serialized audit/metadata/receipt views, principal revocation admission), while keeping `ConsumeOnceReplayLedger` and `RevocationPolicyGuard` fail-closed.
- Unify Ouroboros and RSI evidence receipts across `kiln-domain::ouroboros` and `kiln-domain::rsi` through Aspen's `#![no_std]` `molten-evidence-proof-core` (`attestation`, `lineage`, `rising_tide`, `prooftrace`), retaining mandatory non-empty `non_claims` on every verdict and strictly enforcing `TcbApprovalAttestation::HumanWithBan5NegativeDeny` for any edit touching `CONSTITUTIONAL_TCB_FILES` (`capabilities.rs`, `claims.rs`, `authority.rs`, `ouroboros.rs`, `rsi.rs`).
- Wire the four `#![no_std]` Aspen path dependencies (`molten-retention-core`, `molten-coordination-core`, `molten-vault-core`, `molten-evidence-proof-core`) with `default-features = false` under Mantle-native workspace pinning while achieving net negative shipped prod LOC delta in `crates/kiln-domain`.

## Impact

- **Files**: `crates/kiln-domain/Cargo.toml`, `crates/kiln-domain/src/bao_cas.rs`, `crates/kiln-domain/src/claims.rs`, `crates/kiln-domain/src/authority.rs`, `crates/kiln-domain/src/capabilities.rs`, `crates/kiln-domain/src/ouroboros.rs`, `crates/kiln-domain/src/rsi.rs`, `crates/kiln-domain/src/lib.rs` (plus workspace dependency declarations in `Cargo.toml` / `Cargo.lock` during landing).
- **Invariants & Testing**:
  - `cargo check -p kiln-domain --no-default-features --locked` (`#![no_std]` + `alloc` proof)
  - `cargo test -p kiln-domain -p kiln-conformance --locked`
  - `cargo clippy -p kiln-domain --all-targets --locked -- -D warnings`
  - `cargo-octet guard --pure-core` (verifying 4/7 pure-core crates with `0` findings)
  - `cargo deny check advisories` (`0` CVEs, `deny.toml` `ignore = []`)
  - `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` (`0` findings)
  - `rustfmt --edition 2024 --check crates/kiln-domain/src/*.rs`
  - `nu scripts/vein_octet_precommit.nu all` and Ban 5 production-entrypoint `NegativeDenyReceipt` attestation for frozen `CONSTITUTIONAL_TCB_FILES`.
