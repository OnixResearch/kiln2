## Context

Wave 11 (`factory-single-pane-epistemic-cockpit`) completes the autonomous software factory user experience by turning `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`) into a single-pane epistemic command surface backed directly by `kiln-projections` and `kiln-cli` (`fleet-serve` and `mcp-serve`). It depends on both `factory-overnight-subtractive-rsi-and-mneme-guards` (supplying Mneme epistemic guard signals and subtractive RSI telemetry) and `factory-rising-tide-hil-and-chaoscontrol-stage` (supplying dual-track ChaosControl + Mantle HIL canary receipts and 5-domain parity diffs).

Because `kiln2` enforces a strict `<= 12_000` shipped production LOC ceiling across `<= 8` crates and `--pure-core` isolation on `kiln-projections`, every new projection view and steering handler must stay compact, deterministic, purely functional in `kiln-projections`, and strictly capability-gated at the `kiln-cli` boundary.

## Decisions

### Decision: Project factory epistemic state purely inside `kiln-projections` over the zero-drift Kamacite `CockpitProjectionStream`

**Choice:** Extend `crates/kiln-projections/src/{views.rs,cockpit.rs,lib.rs}` with deterministic, allocation-bounded pure projection structs and fold functions covering five factory telemetry facets:
1. Live Cairn wave progression and dependency readiness.
2. Lattice orchestration round state, budget consumption, and circuit-breaker retry counts (conforming to `contracts/ouroboros-contracts.ncl`).
3. Durable TCB approval queues (`lattice approvals`) with hash-bound proposal digests (`Blake3Hex64::parse_non_placeholder_wire`).
4. Five-domain physical-host shadow-parity diffs (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`) preserving unmasked divergence reporting.
5. Mneme epistemic check verdicts, active compiled guard counts, and mandatory non-empty `non_claims`.

Expose these views via `crates/kiln-cli/src/server.rs` (`fleet-serve`) and `crates/kiln-cli/src/mcp.rs` (`mcp-serve`) over the canonical `CockpitProjectionStream` consumed by `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`), keeping `contracts/cockpit-gui-dto/test_drift.nu` at `0` cross-language schema drift and verifying `--pure-core` compliance on `kiln-projections`.

**Rationale:** Keeping projection transforms pure in `kiln-projections` guarantees deterministic BLAKE3 frame digests across physical hosts (`britton-desktop` and `aspen3`), enables lossless cursor resume (`StreamResumeMode::Incremental` / `FullResync`), and prevents I/O or statefulness from leaking into the projection core.

### Decision: Expose a capability-verified, hash-bound single-operator TCB steering bridge with zero ambient authority

**Choice:** Add bounded operator steering routes/tools in `crates/kiln-cli/src/{server.rs,mcp.rs,commands.rs}` allowing `kiln-cockpit-gui` to dispatch exactly three explicit operator actions:
1. Durable approval decisions -> `lattice approvals decide` (bound to exact `approval_id`, `proposal_blake3`, and decision).
2. Orchestration round advancement -> `lattice orchestration approve` (bound to exact `instance_id`, `round`, and `event_head` BLAKE3 digest).
3. Instant Mantle Merkle generation rollback -> `onix activate --rollback` (bound to target host and verified previous generation BLAKE3 digest, `nix_invocations == 0`).

Every steering request MUST carry an explicit, non-expired, scope-matched capability token validated against `McpTrustDomain` and group/proposal binding digests (`Blake3Hex64::parse_non_placeholder_wire`), pass `secret_screen_core::is_secret_value` / `contains_secret_token` screening, enforce `MAX_FLEET_HTTP_BYTES` / `MAX_MCP_FRAME_BYTES` payload limits, and return a deterministic receipt with mandatory non-empty `non_claims`. Any read-only shadow instance (`shadow_readonly = true`) MUST reject every steering mutation fail closed with zero side effects.

**Rationale:** Binding every UI click to an explicit capability token and exact BLAKE3 proposal/generation digest gives one operator safe, auditable single-pane steering over TCB gates and rollbacks without introducing ambient write privileges, local SQLite caches, or Nix tooling.

### Decision: Keep the workspace strictly within `<= 12_000` shipped prod LOC and `0` drift/advisory findings

**Choice:** Implement all projection extensions and steering dispatchers using compact, reusable table-driven Rust helpers within existing `crates/kiln-projections` and `crates/kiln-cli` modules (no new workspace crates — preserving `<= 8` crates), verified continuously by `kiln-conformance`, `nu contracts/cockpit-gui-dto/test_drift.nu`, `cargo deny check advisories`, `cargo deny check bans` (`ignore = []` + `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `mneme check docs/architecture.mneme --strict --json`, and `nu scripts/vein_octet_precommit.nu all`.

**Rationale:** Preventing crate sprawl and LOC bloat keeps the trusted computing base small, auditable by a single human operator, and well inside Day-0 architectural ceilings.

## Risks / Trade-offs

- **Cross-language DTO drift between `kiln2` and `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`)**: Adding factory projection fields without synchronized contract digests could break GUI deserialization. Mitigation: treat `COCKPIT_DTO_SCHEMA_BLAKE3` and `nu contracts/cockpit-gui-dto/test_drift.nu` as hard merge blockers with `#[serde(deny_unknown_fields)]` on all wire structs.
- **Accidental mutation exposure on read-only shadow servers (`kiln2-shadow.service`)**: Exposing steering routes on `fleet-serve` could violate `external_write_count == 0` in shadow mode. Mitigation: enforce a hard `shadow_readonly` gate at route admission in `server.rs` and `mcp.rs` that unconditionally rejects all steering requests on read-only instances before capability parsing or subprocess dispatch.
- **LOC ceiling pressure in `crates/kiln-cli` and `crates/kiln-projections`**: Expanding both projections and steering endpoints could push shipped prod LOC near `12_000`. Mitigation: reuse existing `dto!`, `hash_domain`, `Blake3Hex64::parse_non_placeholder_wire`, and `screen_secrets` helpers, and verify the exact LOC budget via `kiln-conformance::repo_invariants`.
