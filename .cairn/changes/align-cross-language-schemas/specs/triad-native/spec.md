## ADDED Requirements

### Requirement: Zero cross-language schema drift across Rust, TypeScript, and Lean 4

r[kiln2.triad_native.schema_parity] All shared `kiln2` domain and projection schemas (`ClaimScope`, `FleetDisruptionBudget`, `CockpitSnapshotEnvelope`, `FleetStatusView`, `ClaimsSummaryView`, `MergeTrainRow`, `MergeTrainStatusView`) MUST maintain exact structural field parity across Rust, TypeScript (`contracts/cockpit-gui-dto/index.d.ts`), and Lean 4 (`verification/vermilion/*.lean`) so that `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` exits `0` with zero drifted schema groups.

#### Scenario: Aligned Rust, TypeScript, and Lean 4 schemas pass Vein schema-drift check

r[kiln2.triad_native.schema_parity.accepted]
- GIVEN matching field names and compatible canonical types across `crates/kiln-projections/src/`, `contracts/cockpit-gui-dto/index.d.ts`, and `verification/vermilion/*.lean`
- WHEN `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` and `nu contracts/cockpit-gui-dto/test_drift.nu` execute
- THEN both gates MUST exit `0` with zero drifted schema groups and passing Lean 4 proofs.

#### Scenario: Missing or renamed field in TypeScript or Lean 4 fails schema-drift closed

r[kiln2.triad_native.schema_parity.rejected]
- GIVEN a renamed or missing field in `contracts/cockpit-gui-dto/index.d.ts` or `verification/vermilion/*.lean` relative to its canonical Rust definition
- WHEN `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` executes
- THEN the check MUST exit non-zero naming the drifted schema group and mismatched fields.
