## ADDED Requirements

### Requirement: Pure-core deterministic Cockpit projection stream framing and bounded cursor resumption

r[kiln2.triad_native.cockpit_projection_stream] `kiln-projections` MUST remain a pure-core crate (4/7 pure-core crates: zero persistence, zero network I/O, zero ambient clocks, zero `unsafe`, zero bug-class lint suppressions, within the `<= 8` workspace crate and `<= 12_000` shipped prod LOC ceilings) and MUST project consecutive `SdlcDataspaceSnapshot` transitions together with `CompiledWorkflow`, `MnemeIncidentSignal`, and `RisingTideReceiptSummary` inputs into deterministic `CockpitStreamFrame` values carrying `contract_schema`, `identity_scheme` (`kamacite-preserves-packed-canonical-v2`), pinned `schema_blake3`, `frame_digest`, strictly monotonic `sequence`, `prev_state_digest` chaining, and bounded watch-ring resumption (`<= 4096` events matching `MAX_WATCH_RING_EVENTS`).

#### Scenario: Monotonic Aspen snapshot progression emits deterministic chained Cockpit stream frames

r[kiln2.triad_native.cockpit_projection_stream.accepted]
- GIVEN two consecutive valid `SdlcDataspaceSnapshot` values with non-empty `cluster_id`, strictly increasing `sequence`, matching `prev_state_digest`, and optional Lattice workflow, incident, and Rising-Tide receipt slices
- WHEN `kiln-projections` projects an initial snapshot frame and subsequent incremental `CockpitStreamFrame` delta
- THEN both frames MUST be byte-for-byte deterministic with canonical `frame_digest` values, valid `DrainStatusView` and `FleetStatusView` payloads, and zero `cargo-octet guard --pure-core` findings.

#### Scenario: Stale sequence, broken state-digest chain, excessive cursor gap, or ambient I/O fails closed

r[kiln2.triad_native.cockpit_projection_stream.rejected]
- GIVEN a projection stream transition with empty `cluster_id`, a non-increasing `sequence`, a `prev_state_digest` mismatch against the prior cursor, a cursor gap exceeding `4096` events without full-snapshot resync, or any ambient clock/filesystem/network call inside `crates/kiln-projections/src/`
- WHEN stream frame projection or `cargo-octet guard --pure-core` executes
- THEN projection MUST fail closed with a typed `ProjectionError` (or pure-core guard violation) without emitting a stream frame.

### Requirement: Lossless Kamacite Preserves v2 TypeScript DTO parity for live Cockpit stream contracts

r[kiln2.triad_native.cockpit_dto_stream_parity] Every live Cockpit stream and operator view type exposed by `crates/kiln-projections/src/{cockpit,views}.rs` (`CockpitStreamCursor`, `CockpitStreamDelta`, `CockpitStreamFrame`, `DrainProjectionRow`, `DrainStatusView`, alongside existing `CockpitSnapshotEnvelope`, `FleetStatusView`, `ClaimsSummaryView`, and `MergeTrainStatusView`) MUST be declared in `contracts/cockpit-gui-dto/schema.json`, rendered deterministically by `contracts/cockpit-gui-dto/render.ncl` via in-process `mantle eval` (zero Node/JS dependencies), and pinned identically by `COCKPIT_DTO_SCHEMA_BLAKE3` across `crates/kiln-projections/src/cockpit.rs`, `contracts/cockpit-gui-dto/index.d.ts`, and `contracts/cockpit-gui-dto/manifest.json` with zero cross-language schema drift.

#### Scenario: Regenerated Kamacite DTO contract matches Rust projections and passes Vein schema-drift check

r[kiln2.triad_native.cockpit_dto_stream_parity.accepted]
- GIVEN aligned Rust stream and drain projection definitions in `crates/kiln-projections/src/{cockpit,views}.rs`, updated `contracts/cockpit-gui-dto/schema.json`, regenerated `index.d.ts` and `manifest.json` from `nu contracts/cockpit-gui-dto/generate.nu`, and matching `COCKPIT_DTO_SCHEMA_BLAKE3`
- WHEN `nu contracts/cockpit-gui-dto/generate.nu --check`, `nu contracts/cockpit-gui-dto/test_drift.nu`, and `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` execute
- THEN all three gates MUST exit `0` with zero drifted schema groups and byte-for-byte manifest parity.

#### Scenario: Undocumented Rust field, mismatched schema BLAKE3, or hand-edited TypeScript DTO fails closed

r[kiln2.triad_native.cockpit_dto_stream_parity.rejected]
- GIVEN a stream or view struct/enum modified in `crates/kiln-projections/src/` without regenerating `contracts/cockpit-gui-dto/`, a stale `COCKPIT_DTO_SCHEMA_BLAKE3` constant, or a manual edit to `contracts/cockpit-gui-dto/index.d.ts` or `manifest.json`
- WHEN `nu contracts/cockpit-gui-dto/generate.nu --check`, `nu contracts/cockpit-gui-dto/test_drift.nu`, or `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` executes
- THEN the gate MUST exit non-zero naming the drifted type, line diff, or mismatched digest.
