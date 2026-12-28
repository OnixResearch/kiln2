## Context

`kiln2` maintains Rust projection DTOs, a Kamacite-verified TypeScript contract for Cockpit, and Lean 4 proofs over `ClaimScope` and `FleetDisruptionBudget`. Minor field-name and primitive-type mismatches currently cause `vein --check-schema-drift` to report 7 drifted groups even though the runtime wire format passes `test_drift.nu`.

## Decisions

### Decision: Rust domain and projection structs remain the single canonical schema source

**Choice:** Update the TypeScript declarations in `contracts/cockpit-gui-dto/index.d.ts` and Lean 4 model structures in `verification/vermilion/*.lean` to match the Rust field names and canonical wire types without breaking packed Preserves v2 encoding.

**Rationale:** Keeping Rust as canonical avoids breaking `kiln-domain` wire compatibility while enabling automated fail-closed `vein --check-schema-drift --fail-on-schema-drift` gating on every future Cairn change.

## Risks / Trade-offs

- Editing `verification/vermilion/*.lean` touches the Constitutional TCB and therefore requires `TcbApprovalAttestation::HumanWithBan5NegativeDeny` and fresh Lean 4 kernel re-verification before autonomous admission.
