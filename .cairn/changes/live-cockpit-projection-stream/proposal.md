## Why

`crates/kiln-projections` currently projects static point-in-time `SdlcDataspaceSnapshot` instances into `CockpitSnapshotEnvelope`, `FleetStatusView`, `ClaimsSummaryView`, `DrainStatusView`, `MergeTrainStatusView`, and `RisingTideMandateProjection`, while `contracts/cockpit-gui-dto/` exports a headless Kamacite Preserves v2 TypeScript contract (`index.d.ts`, `manifest.json`) rendered via in-process `mantle eval` of `render.ncl`. To drive live operator views in `OnixResearch/kiln-cockpit-gui` from Aspen Multi-Raft dataspace transitions and Lattice workflow/incident streams without breaking `kiln-projections`'s pure-core boundary (4/7 pure-core crates) or introducing Node/JS build dependencies, `kiln2` needs deterministic incremental Cockpit stream framing, bounded cursor resumption, `DrainStatusView` DTO export, and zero-drift Kamacite contract parity.

## What Changes

- Add pure deterministic live Cockpit stream projection types (`CockpitStreamCursor`, `CockpitStreamDelta`, `CockpitStreamFrame`) in `crates/kiln-projections/src/{cockpit,views,lib}.rs` chaining consecutive `SdlcDataspaceSnapshot` transitions via monotonic `sequence` and `prev_state_digest`, enforcing the `MAX_WATCH_RING_EVENTS = 4096` watch bound, and failing closed on stale sequences, broken digest chains, or unresynced cursor gaps.
- Export `DrainProjectionRow`, `DrainStatusView`, and the live Cockpit stream frame/delta/cursor types through `contracts/cockpit-gui-dto/schema.json` and pure Nickel `contracts/cockpit-gui-dto/render.ncl` (evaluated via `mantle eval`, zero Node/JS deps), pinning the updated `COCKPIT_DTO_SCHEMA_BLAKE3` in `crates/kiln-projections/src/cockpit.rs`, `contracts/cockpit-gui-dto/index.d.ts`, and `contracts/cockpit-gui-dto/manifest.json` under `kamacite-preserves-packed-canonical-v2`.
- Extend `contracts/cockpit-gui-dto/test_drift.nu` with positive and negative stream-frame drift cases while preserving all `kiln2` Day-0 ceilings (`<= 8` workspace crates, `<= 12_000` shipped prod LOC, 0 CVEs / 0 `deny.toml` ignores, 4/7 pure-core crates, and 0 cross-language schema drift).

## Impact

- **Files**: `crates/kiln-projections/src/lib.rs`, `crates/kiln-projections/src/cockpit.rs`, `crates/kiln-projections/src/views.rs`, `contracts/cockpit-gui-dto/schema.json`, `contracts/cockpit-gui-dto/render.ncl`, `contracts/cockpit-gui-dto/index.d.ts`, `contracts/cockpit-gui-dto/manifest.json`, `contracts/cockpit-gui-dto/generate.nu`, `contracts/cockpit-gui-dto/test_drift.nu`
- **Testing**: `cargo test -p kiln-projections -p kiln-conformance --locked`, `nu contracts/cockpit-gui-dto/generate.nu --check`, `nu contracts/cockpit-gui-dto/test_drift.nu`, `nu scripts/vein_octet_precommit.nu all`, `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift`
