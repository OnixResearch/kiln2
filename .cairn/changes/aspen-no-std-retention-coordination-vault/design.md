## Context

`crates/kiln-domain` is the foundational `#![no_std]` + `alloc` pure-core crate of `OnixResearch/kiln2`. It currently re-implements four kernel concerns that Aspen already factors into dedicated `#![no_std]` + `#![forbid(unsafe_code)]` crates with zero I/O, zero clocks, and zero ambient randomness:

1. **Retention & GC Lease Pinning** (`crates/kiln-domain/src/bao_cas.rs` -> `molten-retention-core`): `BaoCasPlan` currently validates GC lease TTLs and pin metadata directly. Delegating `BaoLeasePin` hold admission, TTL bounds, and canonical retention digesting to `molten-retention-core::{holds, guard, vocab, digest}` removes duplicated retention invariants while keeping `artifact-transfer-core` 16 KiB Bao chunk geometry intact.
2. **Claim Fencing & Lease Chronology** (`crates/kiln-domain/src/claims.rs` -> `molten-coordination-core`): `ClaimRegistry` tracks fencing tokens, logical lease expiry windows, and field validation inline. Delegating monotonic fencing-token progression, logical-clock lease expiry evaluation (`chronology`), and field boundary validation (`checks`) to `molten-coordination-core` compresses `claims.rs` without altering any `ClaimRegistry` exclusivity, cap (`MAX_CLAIMS_PER_HOLDER = 6`), whole-repo `.` restriction, or atomic `transfer_host` contract.
3. **Secret-Lease & Revocation Catalog** (`crates/kiln-domain/src/{authority,capabilities}.rs` -> `molten-vault-core`): Secret-scoped credential lease metadata, principal revocation admission, and non-echoing `Debug`/wire representations map cleanly onto `molten-vault-core::SecretCatalog` and its zero-plaintext-retention types (`SecretMetadata`, `PrincipalRevocation`, `SecretScope`), eliminating bespoke secret-catalog scaffolding while preserving `ConsumeOnceReplayLedger` and `RevocationPolicyGuard`.
4. **Ouroboros & RSI Evidence Proof Unification** (`crates/kiln-domain/src/{ouroboros,rsi}.rs` -> `molten-evidence-proof-core`): Both `OuroborosVerdict` and `RsiPromotionVerdict` construct ad-hoc BLAKE3 receipt digests, lineage links, and proof traces. Routing verdict receipt hashing, lineage chaining, Rising-Tide provenance checks, and proof-trace verification through `molten-evidence-proof-core::{attestation, lineage, rising_tide, prooftrace}` eliminates duplicate receipt construction while keeping mandatory non-empty `non_claims` and all five Ouroboros Constitutional Brakes non-bypassable.

## Decisions

### Decision: Subtractive delegation behind existing `kiln-domain` public facades

**Choice:** Keep `kiln-domain`'s public domain API surface (`BaoCasPlan`, `BaoLeasePin`, `ClaimRegistry`, `ClaimError`, `ConsumeOnceReplayLedger`, `RevocationPolicyGuard`, `OuroborosVerdict`, `RsiPromotionVerdict`) and Kamacite/Vermilion field schemas stable while replacing internal hand-rolled validation, chronology, catalog, and receipt-chaining implementations with thin adapters over `molten-retention-core`, `molten-coordination-core`, `molten-vault-core`, and `molten-evidence-proof-core`.

**Rationale:** Preserving wire schemas guarantees zero cross-language schema drift across TypeScript (`contracts/cockpit-gui-dto/index.d.ts`) and Lean 4 (`verification/vermilion/*.lean`), avoids cascading edits across downstream crates, and ensures net subtractive shipped production LOC compression well within the `<= 12_000` ceiling and `<= 8` workspace crates limit.

### Decision: Strict `#![no_std]` + `alloc` and zero-plaintext-retention enforcement

**Choice:** Depend on all four Aspen crates with `default-features = false` so `cargo check -p kiln-domain --no-default-features --locked` compiles purely under `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`, zero ambient clocks, zero filesystem/network I/O, and zero `std::os::unix`. Require every secret-bearing type delegated through `molten-vault-core::SecretCatalog` to scrub/omit plaintext in `Debug`, `Display`, error diagnostics, and serialized receipt payloads.

**Rationale:** `kiln-domain` is one of the 4/7 `--pure-core` crates audited by `cargo-octet guard --pure-core`. Any accidental `std` feature leakage or plaintext echo in `Debug`/serde would breach Day-0 pure-core and security ceilings.

### Decision: Enforce Constitutional TCB freeze with Ban 5 negative-DENY proofs

**Choice:** Because `capabilities.rs`, `claims.rs`, `authority.rs`, `ouroboros.rs`, and `rsi.rs` are listed in `CONSTITUTIONAL_TCB_FILES`, every implementation PR landing this change MUST carry `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban 5 `NegativeDenyReceipt` tests covering fail-closed rejections for each delegated kernel (invalid retention pin/TTL, stale fence/expired lease, revoked principal or plaintext-echo attempt, tampered proof lineage or missing `non_claims`, and unapproved TCB edits).

**Rationale:** Prevents subtractive refactors of frozen TCB files from silently weakening fail-closed checks or bypassing the Ouroboros Constitutional TCB freeze.

## Risks / Trade-offs

- **Transitive dependency or CVE drift from adding four Aspen core crates**: Adding path dependencies could pull unvetted crates or trigger advisory warnings. Mitigation: pin all four crates cleanly to the Mantle-native Aspen cohort with `default-features = false`, run `cargo deny check advisories` enforcing `0` CVEs and `deny.toml` `ignore = []`, and verify `kiln-conformance` `repo_invariants` confirms zero forbidden crates (`rusqlite`, `openssl-sys`, `git2`, `libpijul`, `reqwest`, `serde_yaml`).
- **Adapter boilerplate offsetting LOC savings**: Over-abstracted glue wrappers could turn a subtractive wave into LOC growth. Mitigation: measure shipped production LOC in `crates/kiln-domain/src/` before and after each delegation step and require a net negative LOC delta while staying strictly under `12_000` workspace shipped prod LOC.
- **Subtle behavioral divergence in error variants or digest domains**: Switching internal chronology, retention, vault, or receipt digest calculations could alter existing conformance snapshots. Mitigation: preserve explicit domain-separation tags and run full `kiln-domain` + `kiln-conformance` suites (`bao_cas_and_cairn`, `domain_shadow_parity`, `ouroboros_constitution`, `rsi_anti_goodhart`, `octet_anti_theater`, `repo_invariants`) alongside `vein` schema-drift and `cargo-octet guard --pure-core`.
