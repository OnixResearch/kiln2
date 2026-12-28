## Why

`vein --check-schema-drift` currently detects 7 cross-language schema field discrepancies across Rust (`kiln-projections`, `kiln-domain`), TypeScript (`contracts/cockpit-gui-dto/index.d.ts`), and Lean 4 (`verification/vermilion/ClaimExclusivity.lean`, `verification/vermilion/FdbAndFinalizers.lean`). Closing these structural mismatches makes `vein --check-schema-drift --fail-on-schema-drift` pass with zero drifted groups across all three languages.

## What Changes

- Align TypeScript Cockpit DTO interface field types in `contracts/cockpit-gui-dto/index.d.ts` with canonical Rust structs in `crates/kiln-projections/src/views.rs` and `crates/kiln-projections/src/cockpit.rs`.
- Align Lean 4 structure field names in `verification/vermilion/ClaimExclusivity.lean` (`ClaimScope`) and `verification/vermilion/FdbAndFinalizers.lean` (`FleetDisruptionBudget`) with canonical Rust definitions while preserving all formal proofs.
- Add `vein --check-schema-drift --fail-on-schema-drift` to `scripts/vein_octet_precommit.nu` once zero drift is reached.

## Impact

- **Files**: `contracts/cockpit-gui-dto/index.d.ts`, `contracts/cockpit-gui-dto/test_drift.nu`, `crates/kiln-projections/src/views.rs`, `crates/kiln-projections/src/cockpit.rs`, `verification/vermilion/ClaimExclusivity.lean`, `verification/vermilion/FdbAndFinalizers.lean`
- **Testing**: `nu contracts/cockpit-gui-dto/test_drift.nu`, `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift`, `lean verification/vermilion/ClaimExclusivity.lean`, `lean verification/vermilion/FdbAndFinalizers.lean`, `cargo test -p kiln-projections -p kiln-conformance --locked`
