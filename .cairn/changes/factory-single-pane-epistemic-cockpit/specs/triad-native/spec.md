## ADDED Requirements

### Requirement: Single-pane epistemic factory projection over zero-drift Kamacite `CockpitProjectionStream`

r[kiln2.triad_native.epistemic_cockpit_factory_projection] `kiln-projections` (`crates/kiln-projections/`) and `kiln-cli` (`crates/kiln-cli/` `fleet-serve` and `mcp-serve`) MUST project live Cairn waves, Lattice orchestration rounds, durable TCB approval queues (`lattice approvals`), unmasked 5-domain physical-host shadow-parity diffs (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`), and Mneme epistemic status with mandatory non-empty `non_claims` over the zero-drift Kamacite `CockpitProjectionStream` consumed by `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`). The projection implementation MUST preserve `--pure-core` (`#![forbid(unsafe_code)]`, zero I/O, zero clocks, zero network) on `kiln-projections`, validate every wire digest via `Blake3Hex64::parse_non_placeholder_wire`, enforce `0` cross-language schema drift against `contracts/cockpit-gui-dto/` (`COCKPIT_DTO_SCHEMA_BLAKE3`), respect `contracts/ouroboros-contracts.ncl`, `deny.toml` (`ignore = []` + `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, zero local SQLite, zero Nix (`mantle` only), and zero Python/POSIX.

#### Scenario: Pure-core factory epistemic projection streams zero-drift frames to `kiln-cockpit-gui` within all ceilings

r[kiln2.triad_native.epistemic_cockpit_factory_projection.accepted]
- GIVEN a live Aspen/Lattice snapshot containing active Cairn waves, Lattice orchestration round telemetry, pending `lattice approvals` TCB queue entries, two-host 5-domain shadow-parity diffs, and Mneme epistemic verdicts with valid `Blake3Hex64::parse_non_placeholder_wire` digests and non-empty `non_claims`
- WHEN `kiln-projections` constructs a `CockpitStreamFrame` and `kiln-cli` (`fleet-serve` or `mcp-serve`) serves it to `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`)
- THEN the frame MUST produce deterministic bit-for-bit BLAKE3 digests across hosts, pass `nu contracts/cockpit-gui-dto/test_drift.nu` with `0` cross-language schema drift, pass `--pure-core` and Octet/Vein checks on `kiln-projections`, and keep the workspace within `<= 8` crates and `<= 12_000` shipped prod LOC.

#### Scenario: Schema drift, pure-core impurity, placeholder digest, LOC breach, or missing `non_claims` fails closed

r[kiln2.triad_native.epistemic_cockpit_factory_projection.rejected]
- GIVEN a projection payload carrying an unknown field or mismatched `COCKPIT_DTO_SCHEMA_BLAKE3`, a repeated-hex placeholder digest rejected by `Blake3Hex64::parse_non_placeholder_wire`, empty `non_claims`, secret-bearing text, an I/O or wall-clock call inside `kiln-projections`, a masked shadow-parity divergence, or a workspace exceeding `8` crates or `12_000` shipped prod LOC
- WHEN `kiln-projections`, `kiln-cli`, `contracts/cockpit-gui-dto/test_drift.nu`, or `kiln-conformance` validates the projection
- THEN validation MUST fail closed with explicit contract, digest, purity, or ceiling diagnostics and zero unverified frames emitted.

### Requirement: Bounded capability-verified single-operator TCB steering surface

r[kiln2.triad_native.single_operator_tcb_steering_surface] `kiln-cli` (`fleet-serve` and `mcp-serve`) MUST expose a bounded, capability-verified operator steering bridge connecting `kiln-cockpit-gui` approval and rollback actions exclusively to `lattice approvals decide`, `lattice orchestration approve`, and Mantle Merkle generation rollback (`onix activate --rollback`). Every steering action MUST require an explicit, non-expired, scope-matched capability token validated against `McpTrustDomain`, an exact hash-bound proposal or generation digest validated by `Blake3Hex64::parse_non_placeholder_wire`, secret-screening via `secret_screen_core`, and bounded wire payload limits (`MAX_FLEET_HTTP_BYTES`, `MAX_MCP_FRAME_BYTES`), returning a deterministic receipt with mandatory non-empty `non_claims`. The steering bridge MUST forbid ambient write authority, MUST fail closed on read-only shadow instances (`shadow_readonly = true`), and MUST introduce zero local SQLite, zero Nix invocations (`mantle` only), zero Python/POSIX glue, zero `deny.toml` ignores (`ignore = []`), and zero Octet/Vein findings.

#### Scenario: Capability-verified operator approval or Mantle rollback action executes and emits a hash-bound receipt

r[kiln2.triad_native.single_operator_tcb_steering_surface.accepted]
- GIVEN a non-shadow `fleet-serve` or `mcp-serve` operator endpoint receiving a bounded `kiln-cockpit-gui` steering request carrying a valid, non-expired, scope-matched capability token and a `Blake3Hex64::parse_non_placeholder_wire`-valid proposal, orchestration round, or Mantle rollback generation digest with clean secret screening
- WHEN the steering bridge dispatches `lattice approvals decide`, `lattice orchestration approve`, or Mantle `onix activate --rollback` (`nix_invocations == 0`)
- THEN the bridge MUST execute only the hash-bound action, return a deterministic BLAKE3 receipt containing non-empty `non_claims`, and preserve zero ambient write authority and zero local SQLite state.

#### Scenario: Unauthenticated, wrong-scope, shadow-mode, placeholder-digest, or Nix/SQLite steering request fails closed

r[kiln2.triad_native.single_operator_tcb_steering_surface.rejected]
- GIVEN a steering request missing a capability token, presenting an expired/wrong-scope/wrong-trust-domain token, supplying a mismatched or repeated-hex placeholder digest, targeting a read-only `shadow_readonly = true` instance, exceeding wire byte bounds, containing secrets, or attempting an ambient write, local SQLite mutation, or Nix invocation
- WHEN `fleet-serve` or `mcp-serve` evaluates the steering request
- THEN the bridge MUST reject the request fail closed with zero side effects (`external_write_count == 0`), redacted error messaging, and explicit capability or boundary diagnostics.
