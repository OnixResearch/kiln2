## Context

`kiln-projections` is one of `kiln2`'s four pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections` out of 7 shipped production crates, within the `<= 8` workspace crate and `<= 12_000` shipped prod LOC ceilings). Every function in `crates/kiln-projections/src/{cockpit,views,mandate}.rs` performs zero persistence, zero network I/O, and zero ambient clock access, and `contracts/cockpit-gui-dto/` guarantees byte-for-byte parity between Rust projection types and the TypeScript DTO contract consumed by `OnixResearch/kiln-cockpit-gui` using `kamacite-preserves-packed-canonical-v2` and pure Nickel `render.ncl` evaluated in-process by `mantle eval`.

## Decisions

### Decision: Model live Cockpit updates as pure state-digest-chained delta frames in `kiln-projections`

**Choice:** Express live Cockpit streaming as pure deterministic functions taking `(previous_cursor_or_snapshot, next_snapshot, workflows, incidents, receipts)` and returning `Result<CockpitStreamFrame, ProjectionError>` with explicit `FullSnapshot` vs `Delta` variants, monotonic `sequence`, `prev_state_digest` chaining, and bounded `MAX_WATCH_RING_EVENTS = 4096` cursor gap checks—leaving WebSocket/SSE/IPC transport strictly outside `kiln-projections` at the `kiln-cli` boundary.

**Rationale:** Preserves FCIS pure-core compliance (`cargo-octet guard --pure-core`), matches the Lean 4 `WatchRing` bound (`MAX_WATCH_RING_EVENTS = 4096`) proven in `verification/vermilion/ClaimExclusivity.lean`, and allows deterministic differential replay without sockets or wall-clock timers.

### Decision: Keep `contracts/cockpit-gui-dto/schema.json` + `render.ncl` as the single lossless Kamacite v2 source of truth

**Choice:** Add `DrainProjectionRow`, `DrainStatusView`, `CockpitStreamCursor`, `CockpitStreamDelta`, and `CockpitStreamFrame` to `contracts/cockpit-gui-dto/schema.json`, regenerate `index.d.ts` and `manifest.json` exclusively through `nu contracts/cockpit-gui-dto/generate.nu` (`mantle eval render.ncl`), and pin the resulting `schema_blake3` in `crates/kiln-projections/src/cockpit.rs::COCKPIT_DTO_SCHEMA_BLAKE3`.

**Rationale:** Eliminates hand-edited TypeScript drift, maintains zero Node/JS/npm dependencies in `kiln2`, and satisfies both `contracts/cockpit-gui-dto/test_drift.nu` and `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` with zero drifted schema groups.

## Risks / Trade-offs

- Exporting stream frame and drain DTO types changes `contracts/cockpit-gui-dto/schema.json` and therefore rotates `COCKPIT_DTO_SCHEMA_BLAKE3`; `crates/kiln-projections/src/cockpit.rs`, `index.d.ts`, and `manifest.json` must be updated atomically in the same change so `generate.nu --check` and `kiln-conformance::verify_cockpit_gui_dto_contract` stay green.
- `crates/kiln-projections` must never import async runtimes, sockets, `std::time::SystemTime`, or `std::fs` even when modeling live streams; transport fan-out remains isolated to `kiln-cli`.
- Shipped production LOC additions in `crates/kiln-projections/src/` must stay compact to preserve the workspace `<= 12_000` shipped prod LOC ratchet and zero-suppression (`bug_class_allow_max = 0`, `split_at_max = 0`) quality ceilings.
