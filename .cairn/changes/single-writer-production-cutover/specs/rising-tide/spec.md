## ADDED Requirements

### Requirement: Fail-closed single-writer cutover gate, monotonic epoch fence, and Mneme ratification

r[kiln2.rising_tide.single_writer_cutover_gate] `kiln2 cutover-gate` (`crates/kiln-cli`) and `crates/kiln-conformance` MUST enforce a fail-closed single-writer cutover gate prior to activating production writes on `kiln2` (`kiln-aspen-actors`, `kiln-forge-github`, `kiln-forge-radicle`), requiring: (1) an admitted Phase 2 five-domain shadow-parity receipt digest, (2) dual-track Rising-Tide promotion (`fresh_physical_host` across `>= 2` distinct physical hosts AND `deterministic_chaoscontrol_vm` from `chaoscontrol-explore`), (3) verified revocation of legacy `kiln-fleet` and legacy GitHub/Radicle forge write tokens (`legacy_writer_revoked == true`, `legacy_forge_tokens_revoked == true`) paired with strictly higher epoch fencing (`kiln2_epoch > legacy_epoch`) so dual-writer authority is impossible, (4) mandatory non-empty `non_claims`, and (5) strict `mneme check docs/architecture.mneme --strict --json` consistency while upholding `<= 8` workspace crates, `<= 12_000` shipped prod LOC, and 0 CVEs / 0 `deny.toml` ignores.

#### Scenario: Complete qualification, revoked legacy writers, and higher epoch admit single-writer cutover with exit 0

r[kiln2.rising_tide.single_writer_cutover_gate.accepted]
- GIVEN a `kiln2 cutover-gate` invocation supplying an admitted Phase 2 shadow-parity receipt digest, passing dual-track Rising-Tide qualification (`fresh_physical_host >= 2` distinct hosts and `deterministic_chaoscontrol_vm`), `legacy_writer_revoked = true`, `legacy_forge_tokens_revoked = true`, `kiln2_epoch > legacy_epoch`, a verified staging rollback drill, single-trunk `onix-deploy` metadata, and non-empty `non_claims`, alongside a strictly valid `docs/architecture.mneme`
- WHEN `kiln2 cutover-gate` and `mneme check docs/architecture.mneme --strict --json` execute
- THEN `kiln2 cutover-gate` MUST emit a deterministic JSON verdict with `admitted = true` and exit `0`, and `mneme check` MUST exit `0`.

#### Scenario: Unrevoked legacy writer, non-monotonic epoch, or missing qualification fails closed with non-zero exit

r[kiln2.rising_tide.single_writer_cutover_gate.rejected]
- GIVEN a `kiln2 cutover-gate` invocation where `legacy_writer_revoked = false`, `legacy_forge_tokens_revoked = false`, `kiln2_epoch <= legacy_epoch`, either `fresh_physical_host >= 2` or `deterministic_chaoscontrol_vm` qualification is missing/substituted, or `non_claims` is empty
- WHEN `kiln2 cutover-gate` evaluates the cutover request
- THEN it MUST emit `admitted = false` with explicit violation codes and exit with `ExitCode::FAILURE` (non-zero) without permitting write activation.

### Requirement: Single-trunk `onix-deploy` NixOS rollout, ordered rollback drill, and post-soak legacy archival

r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill] Production host cutovers and legacy `kiln` systemd service decommissioning MUST execute strictly via single-trunk `onix-deploy <host>` from `onix-core` `main` (enforcing `<= 30m` `<host> system` claim hygiene, host smoke checks, and `$PREV_GEN` auto-rollback on failure, with zero ad-hoc `switch-to-configuration` commands from feature branches), MUST require a pre-cutover staging rollback drill receipt exercising the exact ordered sequence `revoke_kiln2_write_credentials -> switch_kiln2_read_only_shadow -> reconcile_journal -> restore_legacy_kiln_single_writer`, and MUST gate Phase 4 archival of `OnixResearch/kiln` on a >= 7-day production soak with zero rollback triggers and a 16 KiB Bao-verified immutable archive receipt bundle documented in `docs/cutover-runbook.md`.

#### Scenario: Verified ordered rollback drill, `onix-deploy` main rollout, and 7-day clean soak pass cutover and archival gates

r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill.accepted]
- GIVEN a staging rollback drill receipt recording the exact 4-step sequence (`revoke_kiln2_write_credentials`, `switch_kiln2_read_only_shadow`, `reconcile_journal`, `restore_legacy_kiln_single_writer`), single-trunk `onix-deploy` rollout provenance from `onix-core` `main`, and (for Phase 4 archival) `soak_days >= 7` with `rollback_triggers = 0` and a valid 16 KiB Bao archive root
- WHEN `kiln2 cutover-gate` and `crates/kiln-conformance/tests/single_writer_cutover.rs` validate the transition
- THEN rollout and archival gates MUST admit the transition with zero ordering or deployment-hygiene violations.

#### Scenario: Out-of-order rollback drill, ad-hoc `switch-to-configuration`, or premature archival fails closed

r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill.rejected]
- GIVEN a cutover or archival request that omits the staging rollback drill, restores legacy `kiln` before revoking `kiln2` write credentials, deploys via ad-hoc `switch-to-configuration` from a non-`main` branch, or requests legacy `OnixResearch/kiln` decommission/archival with `soak_days < 7` or `rollback_triggers > 0`
- WHEN `kiln2 cutover-gate` or `crates/kiln-conformance/tests/single_writer_cutover.rs` runs
- THEN admission MUST fail closed with explicit violation codes and exit non-zero.
