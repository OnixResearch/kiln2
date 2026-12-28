## Phase 1: Schema Alignment & Verification

- [ ] [serial] Align `CockpitSnapshotEnvelope`, `FleetStatusView`, `ClaimsSummaryView`, `MergeTrainRow`, and `MergeTrainStatusView` types in `contracts/cockpit-gui-dto/index.d.ts` with `crates/kiln-projections/src/{views,cockpit}.rs` linked to r[kiln2.triad_native.schema_parity].
- [ ] [serial] Align `ClaimScope` and `FleetDisruptionBudget` field names in `verification/vermilion/{ClaimExclusivity,FdbAndFinalizers}.lean` and re-verify Lean 4 proofs linked to r[kiln2.triad_native.schema_parity].
- [ ] [serial] Verify `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` reports zero drifted groups and land via `cairn land align-cross-language-schemas --today --execute` linked to r[kiln2.triad_native.schema_parity].
