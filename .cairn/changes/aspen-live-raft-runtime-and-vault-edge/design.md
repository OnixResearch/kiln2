## Context

`aspen-live-raft-runtime-and-vault-edge` is the first Wave 8 change, building on `aspen-world-prolly-and-playback-spine` and `aspen-compute-capacity-and-dag-sync` to connect `kiln2`'s thin `crates/kiln-cli` operator boundary to the live Aspen (`molten`) Multi-Raft runtime, Iroh QUIC mesh, and `aspen-vault.service`. All four pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) stay strictly `#![no_std]` or I/O-free; all durable runtime state, network framing, and secret-authority communication live exclusively behind `crates/kiln-cli` and the external `molten` / `aspen-vault` daemon boundaries.

## Decisions

### Decision: Replace `offline_snap` and raw TCP peer transport with `molten-raft-runtime` + `molten-fabric-transport` boundaries

**Choice:** Remove the ephemeral `offline_snap` fallback loop and raw `TcpStream` peer calls from `crates/kiln-cli/src/server.rs` for live and replicated shadow modes, binding `kiln-cli` to `molten-raft-runtime` (Raft §9.6 Pre-Vote to prevent partitioned-node term inflation, Raft §3.10 `TransferLeadership` for clean host-drain leader handoff, and Redb-backed hard-state, log, and BLAKE3-verified snapshot storage — zero local SQLite) over mutual-authenticated Iroh QUIC transport (`molten-fabric-transport`) hosted by `molten.service` and `molten-fabric.service`.

**Rationale:** An in-memory `offline_snap` loop always reports `sequence = 0` and cannot survive restarts or reflect replicated multi-host state, while unauthenticated raw TCP sockets violate mutual-authentication and partition-isolation invariants. Delegating Raft state persistence to `molten-raft-runtime`'s Redb store and peer transport to `molten-fabric-transport` over `molten` daemon/runtime boundaries eliminates custom Raft and local SQLite, keeps `kiln2` at `<= 8` crates and `<= 12_000` shipped prod LOC, and maintains `deny.toml` at `ignore = []` with `0` CVEs.

### Decision: Anchor webhook HMAC, Ed25519 signing leases, and Phase 3 revocation receipts in live `aspen-vault.service`

**Choice:** Add a compact `crates/kiln-cli/src/vault.rs` client talking strictly to loopback `aspen-vault.service` (`127.0.0.1:8443`, `molten-vault-core` envelope-encrypted secret catalog) with `secret-screen-core` zero-echo enforcement. Route three secret-bearing flows through `aspen-vault`:
1. GitHub webhook HMAC verification (`X-Hub-Signature-256`) using vault-resident webhook secrets without ever printing or persisting raw secret material on disk.
2. Short-lived Ed25519 signing leases for Bao CAS / Valence attestation envelopes with explicit TTL and revocation-generation pinning.
3. Cryptographically verifiable Phase 3 legacy write-token revocation receipts (`VaultRevocationReceipt` signed by `aspen-vault` over `(legacy_epoch, revoked_principals, vault_generation, issued_at_utc, receipt_digest)`), upgrading `kiln2 cutover-gate` (`CutoverAuthorityArgs` in `crates/kiln-cli/src/commands.rs`) to fail closed unless valid signed revocation receipts are verified instead of trusting raw CLI booleans.

**Rationale:** Unverified CLI boolean flags (`--legacy-writer-revoked`, `--legacy-forge-tokens-revoked`) can be flipped by operator typo or stale scripts without proving that legacy `kiln-fleet` and forge adapter tokens were actually revoked. Requiring `aspen-vault`-signed revocation receipts binds Phase 3 single-writer cutover to cryptographic authority state while keeping all secret material inside `molten-vault-core`.

### Decision: Ratify runtime durability and vault authority in `docs/architecture.mneme` and `docs/cutover-runbook.md`

**Choice:** Extend `docs/architecture.mneme` with ratified epistemic assertions covering the live `molten-raft-runtime` Redb/Iroh fabric boundary (`zero-local-sqlite`, Raft §9.6 Pre-Vote, Raft §3.10 `TransferLeadership`) and `aspen-vault` cryptographic revocation-receipt law, validated zero-write via `mneme check docs/architecture.mneme --strict --json`. Update `docs/cutover-runbook.md` to replace legacy Nix references and raw boolean flag examples with Mantle-native (`mantle` only, `/mantle/store`) `molten.service`, `molten-fabric.service`, and `aspen-vault.service` verification and revocation-receipt commands.

**Rationale:** Ensures Mneme architectural memory and operator procedures remain strictly consistent with live code and prevents epistemic drift between `kiln-cli`, `aspen.ncl`, and `docs/cutover-runbook.md`.

## Risks / Trade-offs

- **Dependency CVE and LOC pressure from runtime crates**: Pulling heavy transitive trees into `crates/kiln-cli` could introduce CVEs, violate `deny.toml` `ignore = []`, or push shipped prod LOC toward `12_000`. Mitigation: communicate across the `molten` / `aspen-vault` daemon boundaries using minimal canonical protocol types, run `cargo deny check advisories` on every dependency edit, and enforce `production_rust_loc_within_ceiling` in `repo_invariants`.
- **Vault unavailability during incident rollback**: If `aspen-vault.service` is unreachable during a cutover attempt, `kiln2 cutover-gate` must never fall back to boolean flags or cached unsigned responses. Mitigation: fail closed with explicit `vault_unavailable` / `revocation_receipt_unverified` violation codes and preserve the ordered 4-step rollback path back to read-only shadow mode.
- **Silent fallback to empty in-memory state**: If `molten.service` or `molten-fabric.service` loses quorum or fails BLAKE3 snapshot verification, serving an empty `offline_snap` would mask divergence. Mitigation: delete live `offline_snap` fallback paths and return structured fail-closed transport/integrity errors with non-empty `non_claims`.
