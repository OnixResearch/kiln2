## ADDED Requirements

### Requirement: Durable Aspen Multi-Raft runtime and mutual-authenticated Iroh QUIC fabric edge

r[kiln2.triad_native.live_molten_raft_and_fabric_edge] `crates/kiln-cli` MUST replace its ephemeral in-memory `offline_snap` loop and raw TCP peer transport with durable Multi-Raft replication (`molten-raft-runtime` supporting Raft §9.6 Pre-Vote, Raft §3.10 `TransferLeadership`, and Redb-backed hard-state, log, and BLAKE3-verified snapshot persistence with zero local SQLite) and mutual-authenticated Iroh QUIC transport (`molten-fabric-transport`) across `molten` daemon/runtime boundaries. Every emitted runtime receipt and projection response MUST carry mandatory non-empty `non_claims` and strictly uphold all `kiln2` Day-0 ceilings: `<= 8` workspace crates, `<= 12_000` shipped production Rust LOC, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), zero Nix (`mantle` only), zero Python/POSIX, `#![forbid(unsafe_code)]`, and pure-core isolation across `kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, and `kiln-projections`.

#### Scenario: Durable Multi-Raft Redb snapshot and mutual-authenticated Iroh QUIC fabric edge serve verified projections

r[kiln2.triad_native.live_molten_raft_and_fabric_edge.accepted]
- GIVEN healthy `molten.service` and `molten-fabric.service` instances operating `molten-raft-runtime` (Raft §9.6 Pre-Vote enabled, Raft §3.10 `TransferLeadership` supported, Redb hard-state/log/snapshot verified by BLAKE3, zero local SQLite) over mutual-authenticated Iroh QUIC (`molten-fabric-transport`)
- WHEN `kiln-cli` binds to the live Multi-Raft edge, replays a BLAKE3-verified Redb snapshot across a leader transfer or restart, and projects read-only `shadow-onix-prod` responses
- THEN `kiln-cli` MUST serve monotonically advancing verified snapshots with deterministic `state_digest` and `COCKPIT_DTO_SCHEMA_BLAKE3` parity, non-empty `non_claims`, `<= 8` crates, `<= 12_000` shipped prod LOC, and `0` CVEs / `0` `deny.toml` ignores.

#### Scenario: Corrupted Redb snapshot BLAKE3, unauthenticated raw TCP peer, quorum loss, or silent `offline_snap` fallback fails closed

r[kiln2.triad_native.live_molten_raft_and_fabric_edge.rejected]
- GIVEN a live `kiln-cli` runtime invocation encountering a BLAKE3 mismatch on Redb hard-state/snapshot recovery, an unauthenticated or raw TCP peer transport attempt instead of mutual-authenticated Iroh QUIC, Raft quorum loss, a regressed Aspen generation, a local SQLite backend, or a `deny.toml` ignore entry
- WHEN `kiln-cli` validates the runtime edge or `kiln-conformance` audits repository invariants
- THEN admission MUST fail closed with explicit integrity or transport violation diagnostics and non-zero exit
- AND `kiln-cli` MUST NEVER silently fall back to an ephemeral in-memory `offline_snap` state.

### Requirement: Live `aspen-vault.service` secret authority and cryptographic Phase 3 revocation receipts

r[kiln2.triad_native.live_aspen_vault_secret_authority] `crates/kiln-cli` and forge/cutover flows MUST connect to live `aspen-vault.service` (`127.0.0.1:8443`, `molten-vault-core` envelope-encrypted secret catalog) for GitHub webhook HMAC verification, bounded Ed25519 signing leases, and cryptographically verifiable Phase 3 legacy write-token revocation receipts that replace unverified CLI boolean revocation flags in `kiln2 cutover-gate`. All vault interactions MUST enforce `secret-screen-core` zero-echo hygiene and non-empty `non_claims`, MUST be ratified in `docs/architecture.mneme` passing `mneme check docs/architecture.mneme --strict --json`, and MUST be documented with Mantle-native (`mantle` only, zero Nix, zero Python/POSIX) operator commands in `docs/cutover-runbook.md`.

#### Scenario: Verified `aspen-vault` HMAC, Ed25519 signing lease, and signed revocation receipts admit forge and Phase 3 cutover flows

r[kiln2.triad_native.live_aspen_vault_secret_authority.accepted]
- GIVEN a reachable `aspen-vault.service` (`127.0.0.1:8443`) backed by `molten-vault-core` issuing verified GitHub webhook HMAC checks, a bounded Ed25519 signing lease within its effective TTL, and signed Phase 3 legacy write-token revocation receipts bound to `legacy_epoch < kiln2_epoch`, alongside a ratified `docs/architecture.mneme` and updated `docs/cutover-runbook.md`
- WHEN `kiln-cli` executes webhook verification, signing-lease retrieval, `kiln2 cutover-gate`, and `mneme check docs/architecture.mneme --strict --json`
- THEN all cryptographic checks MUST pass with zero echoed secret material, `kiln2 cutover-gate` MUST admit the transition with non-empty `non_claims` and exit `0`, and `mneme check` MUST exit `0`.

#### Scenario: Unverified boolean revocation flag, unreachable vault, invalid signature, expired lease, or Mneme drift fails closed

r[kiln2.triad_native.live_aspen_vault_secret_authority.rejected]
- GIVEN a `kiln2 cutover-gate` or forge flow attempting to assert legacy token revocation using only an unverified CLI boolean flag without an `aspen-vault`-signed revocation receipt, encountering an unreachable `aspen-vault.service`, presenting a forged/expired Ed25519 lease or mismatched `legacy_epoch`, echoing secret material, omitting `non_claims`, or failing `mneme check docs/architecture.mneme --strict --json`
- WHEN `kiln-cli` or `mneme check` evaluates the request
- THEN admission MUST fail closed with explicit violation codes (`revocation_receipt_unverified`, `vault_unavailable`, `lease_expired`, or `secret_screen_violation`) and exit non-zero without authorizing forge egress or Phase 3 single-writer activation.
