## Context

`single-writer-production-cutover` is the final cutover change in `kiln2`, depending directly on `cairn-autonomous-ouroboros-daemon`, `live-mcp-and-fleet-cli-server`, and `shadow-parity-and-chaoscontrol-qualification`. It operationalizes Phases 3 and 4 of legacy `OnixResearch/kiln`'s cutover plan (`cutover-to-kiln2-aspen-lattice-projection`): rehearsing the staging rollback drill, revoking legacy `kiln-fleet` and forge adapter write authority, promoting `kiln2` (`kiln-aspen-actors`, `kiln-forge-github`, `kiln-forge-radicle`, `kiln-cli`, `kiln-projections`) under a strictly higher fencing generation, completing a 7-day production soak across CLI shims and `OnixResearch/kiln-cockpit-gui`, decommissioning legacy `kiln` systemd services via `onix-deploy`, and archiving `OnixResearch/kiln` with a Bao-verified immutable receipt bundle.

## Decisions

### Decision: Gate single-writer promotion through a pure fail-closed `kiln2 cutover-gate` CLI evaluator

**Choice:** Implement `run_cutover_gate` in `crates/kiln-cli/src/commands.rs` (wired into `crates/kiln-cli/src/main.rs` with strict `ExitCode::SUCCESS` iff `admitted == true` and `ExitCode::FAILURE` otherwise) that validates a structured `SingleWriterCutoverAttestation` containing the Phase 2 shadow-parity receipt digest, dual-track Rising-Tide promotion (`fresh_physical_host >= 2` + `deterministic_chaoscontrol_vm`), staging rollback drill receipt, legacy checkpoint & write-revocation state (`legacy_writer_revoked == true`, `legacy_forge_tokens_revoked == true`, `kiln2_epoch > legacy_epoch`), single-trunk `onix-deploy` deployment metadata, and non-empty `non_claims`.

**Rationale:** Placing the gate in the thin `kiln-cli` operator boundary (backed by `kiln-domain` BLAKE3 digest types and `kiln-projections` Rising-Tide rules) keeps `kiln-domain` and `kiln-aspen-actors` `#![no_std]` pure, adds zero new crates (`<= 8` crates), keeps shipped production LOC well below `12_000`, and guarantees that operators and automation cannot accidentally run dual writers.

### Decision: Enforce single-trunk `onix-deploy` rollout and ordered rollback drill before writer switch

**Choice:** Require every NixOS fleet host cutover and legacy `kiln` decommission to use `onix-deploy <host>` from `onix-core` `main` (which claims `<host> system` for `<= 30m` with an unconditional release trap, builds locally, gates on smoke checks, and auto-rolls back to `$PREV_GEN` on failure) and require a verified staging rollback drill receipt proving the exact 4-step rollback sequence: (1) revoke `kiln2` write credentials, (2) switch `kiln2` to read-only shadow mode, (3) reconcile journal, (4) restore legacy `kiln` single writer.

**Rationale:** Ad-hoc `switch-to-configuration` commands bypass host claim fencing and automated `$PREV_GEN` rollback, while reversing steps (1) and (4) during rollback would briefly create two active writers. Failing closed on out-of-order drills or non-`onix-deploy` deploys eliminates both failure modes.

### Decision: Ratify cutover and archival invariants in `docs/architecture.mneme`

**Choice:** Declare and ratify the single-writer cutover and legacy `kiln` archival epistemic assertions in `docs/architecture.mneme` and verify zero-write consistency via `mneme check docs/architecture.mneme --strict --json`, paired with a concise operator runbook in `docs/cutover-runbook.md` covering 16 KiB Bao-verified archive bundle export (`kiln2 cas-plan` / `cas-share`) for legacy `OnixResearch/kiln`.

**Rationale:** Keeps `kiln2`'s Mneme architectural memory strictly aligned with live production authority boundaries and prevents silent epistemic drift between code, deployment practice, and governance specs.

## Risks / Trade-offs

- **Dual-writer split-brain during cutover window**: If legacy `kiln-fleet` or `kiln-adapter-{github,radicle}` retains an active write token while `kiln2` starts writing, overlapping claims or duplicate forge statuses can occur. Mitigation: fail closed unless both `legacy_writer_revoked` and `legacy_forge_tokens_revoked` are attested true and `kiln2_epoch > legacy_epoch` before `kiln2` write credentials are activated.
- **Premature legacy archival before soak completion**: Decommissioning legacy `kiln` systemd services or archiving `OnixResearch/kiln` before a clean 7-day production soak would complicate emergency rollback. Mitigation: require `soak_days >= 7` and `rollback_triggers == 0` in the Phase 4 archival gate check and retain the Bao-verified archive bundle.
- **Shipped production LOC budget**: Adding verbose CLI structs in `crates/kiln-cli` could pressure the `12_000` shipped LOC ceiling. Mitigation: keep `run_cutover_gate` compact and verify `production_rust_loc_within_ceiling` in `repo_invariants`.
