# Rising Tide Specification

## Purpose

Defines the `rising-tide` capability for `OnixResearch/kiln2`: non-substitutable Valence Evidence IR provenance classes, mandatory non-empty `non_claims`, zero forbidden shell-glue executables, independent multi-host physical qualification (`min_distinct_physical_hosts >= 2`) bound to `host-control-core` and `artifact-binding-core`, and fail-closed promotion and CLI exit semantics.

## Requirements

### Requirement: Strict non-substitutable evidence provenance classes

r[kiln2.rising_tide.provenance] `kiln-lattice-compiler::rising_tide_mandate` and `kiln-lattice-compiler::promotion` MUST treat `fresh_physical_host`, `deterministic_chaoscontrol_vm`, `hermetic_local_vm`, `cassette_replay`, and `loopback_unit` as disjoint, non-substitutable provenance classes where `satisfies(observed, required)` returns `true` strictly iff `observed == required`. `cassette_replay` and `loopback_unit` MUST NEVER satisfy `fresh_physical_host`, `deterministic_chaoscontrol_vm`, or `hermetic_local_vm`, and VM classes MUST NEVER substitute for `fresh_physical_host` or for each other.

#### Scenario: Exact matching provenance class satisfies the selected promotion profile

r[kiln2.rising_tide.provenance.accepted]
- GIVEN a `ValenceEvidenceEnvelope` (`valence.evidence-bundle.v1`) targeting `PromotionProfile::FleetMultiHost`, `ChaosControlVm`, or `HermeticLocalVm`
- WHEN every observed stage carries the exact matching `MandateProvenanceClass` (`fresh_physical_host`, `deterministic_chaoscontrol_vm`, or `hermetic_local_vm`)
- THEN provenance verification MUST pass with zero provenance-substitution violations.

#### Scenario: Cross-class or replay provenance substitution fails closed

r[kiln2.rising_tide.provenance.rejected]
- GIVEN a `FleetMultiHost`, `ChaosControlVm`, or `HermeticLocalVm` promotion check supplied with `cassette_replay`, `loopback_unit`, or a mismatched VM provenance class
- WHEN `evaluate_rising_tide_mandate` or `evaluate_sdlc_promotion` evaluates the evidence
- THEN admission MUST be denied fail closed with `E_RTM_CASSETTE_REPLAY_NOT_FRESH`, `E_RTM_LOOPBACK_UNIT_NOT_FRESH`, or `E_RTM_PROVENANCE_SUBSTITUTION`.

### Requirement: Mandatory non-empty non_claims on evidence envelopes, stages, and check targets

r[kiln2.rising_tide.non_claims] Every `ValenceEvidenceEnvelope`, every `StageEvidenceObservation`, and every `mantle.ncl` check target MUST declare at least one non-empty, non-whitespace entry in `non_claims`. Any missing, empty, or whitespace-only `non_claims` list MUST fail closed with `E_RTM_MISSING_NON_CLAIMS` and MUST block promotion.

#### Scenario: Explicit non-empty non_claims satisfy epistemic disclosure checks

r[kiln2.rising_tide.non_claims.accepted]
- GIVEN a `ValenceEvidenceEnvelope` and all of its stage observations carrying non-empty, non-whitespace `non_claims` statements
- WHEN `evaluate_rising_tide_mandate` runs
- THEN no `E_RTM_MISSING_NON_CLAIMS` violation MAY be emitted and `auth_non_claims` from `artifact_auth_core::required_non_claims()` MUST be included in the report.

#### Scenario: Missing or blank non_claims fail closed

r[kiln2.rising_tide.non_claims.rejected]
- GIVEN an envelope or stage observation with an empty `non_claims` list or a whitespace-only string entry
- WHEN `evaluate_rising_tide_mandate` or `run_rising_tide_check` runs
- THEN the gate MUST emit `E_RTM_MISSING_NON_CLAIMS` and refuse promotion.

### Requirement: Zero forbidden shell-glue executables in Rising-Tide evidence

r[kiln2.rising_tide.no_shell_glue] Rising-Tide promotion gates MUST inspect every stage's `executable` through `is_forbidden_shell_glue_executable` and MUST reject all forbidden shell or script glue binaries (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`) with `E_RTM_SHELL_GLUE_FORBIDDEN`, setting `mantle_native = false` on the resulting projection.

#### Scenario: Direct compiled or Nushell binaries pass shell-glue hygiene

r[kiln2.rising_tide.no_shell_glue.accepted]
- GIVEN stage observations invoking direct non-glue executables such as `kiln2`, `cargo`, `lattice`, or `nu`
- WHEN `evaluate_rising_tide_mandate` and `project_rising_tide_mandate` evaluate the stages
- THEN zero `E_RTM_SHELL_GLUE_FORBIDDEN` violations MUST be recorded and `mantle_native` MUST remain `true`.

#### Scenario: Shell-glue executable in any stage fails closed

r[kiln2.rising_tide.no_shell_glue.rejected]
- GIVEN any stage observation whose `executable` is `sh`, `bash`, `zsh`, `dash`, `python`, or `python3`
- WHEN `evaluate_rising_tide_mandate` or `kiln2 rising-tide-check` runs
- THEN the gate MUST record `E_RTM_SHELL_GLUE_FORBIDDEN`, set `mantle_native = false`, and refuse promotion.

### Requirement: Independent multi-host physical qualification floor and host-control binding

r[kiln2.rising_tide.multi_host] `PromotionProfile::FleetMultiHost` MUST enforce `min_distinct_physical_hosts >= 2` (`MIN_MULTI_HOST_PHYSICAL_HOSTS = 2`), requiring at least two distinct `physical_host_id` values and two distinct `routable_address` values across `HostEndpointObservation` records, validated `host-control-core` `HostSelector` and `HostTopologySnapshot` bindings, pinned `artifact-binding-core` evidence identity resolution, and optional `artifact-auth-core` Ed25519 signature evaluation.

#### Scenario: Two distinct physical hosts with valid host-control selectors pass fleet promotion

r[kiln2.rising_tide.multi_host.accepted]
- GIVEN a `FleetMultiHost` profile with `min_distinct_physical_hosts = 2`, fresh physical-host stage observations naming two distinct `physical_host_id`s and two distinct `routable_address`es, valid `host-control-core` selectors, and valid artifact binding metadata
- WHEN `enforce_rising_tide_mandate` runs
- THEN it MUST return `Ok(RisingTideMandateReport)` with `admitted = true`, `validated_host_selectors` populated, and a deterministic BLAKE3 `report_digest`.

#### Scenario: Below-floor host count, same-host substitution, or invalid host-control selector fails closed

r[kiln2.rising_tide.multi_host.rejected]
- GIVEN a `FleetMultiHost` request with `min_distinct_physical_hosts < 2`, duplicate `physical_host_id` or `routable_address` endpoints, or invalid `host-control-core` selector or artifact binding fields
- WHEN `build_promotion_gate`, `enforce_rising_tide_mandate`, or `run_rising_tide_check` runs
- THEN admission MUST fail closed with `InsufficientMultiHostFloor` / `E_RTM_INSUFFICIENT_MULTI_HOST_FLOOR`, `E_RTM_SAME_HOST_SUBSTITUTION`, `E_RTM_INVALID_HOST_CONTROL_BINDING`, or `E_RTM_INVALID_ARTIFACT_BINDING`.

### Requirement: Fail-closed promotion API and CLI exit semantics

r[kiln2.rising_tide.fail_closed_cli] `enforce_rising_tide_mandate`, `require_promoted`, and `kiln2 rising-tide-check` MUST fail closed on any failed stage (`E_RTM_STAGE_FAILED_NO_PROMOTION`), empty stage set (`E_RTM_EMPTY_STAGE_SET`), malformed `<ID=ADDR>` host argument, or mandate violation. `kiln2 rising-tide-check` MUST emit the structured JSON `RisingTideMandateProjection` and exit with `ExitCode::FAILURE` (non-zero) whenever `promoted == false`, returning `ExitCode::SUCCESS` (`0`) strictly when `promoted == true` and `violation_count == 0`.

#### Scenario: Compliant multi-host rising-tide-check prints JSON projection and exits 0

r[kiln2.rising_tide.fail_closed_cli.accepted]
- GIVEN `kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh-physical-host` with two distinct `--host ID=ADDR` endpoints, at least one `--non-claim`, and a clean `--executable kiln2`
- WHEN the CLI dispatches the command
- THEN stdout MUST contain a valid JSON `RisingTideMandateProjection` with `promoted = true` and `violation_count = 0`
- AND the process MUST exit with code `0`.

#### Scenario: Any Rising-Tide violation or failed stage causes non-zero CLI exit without promotion

r[kiln2.rising_tide.fail_closed_cli.rejected]
- GIVEN `kiln2 rising-tide-check` invoked with `cassette-replay`, `--executable bash`, missing `--non-claim`, fewer than 2 distinct hosts, or a malformed `--host` argument
- WHEN the CLI dispatches the command
- THEN `kiln2 rising-tide-check` MUST report `promoted = false` (or an explicit CLI validation error)
- AND the process MUST exit with non-zero status (`ExitCode::FAILURE`).

### Requirement: Five-domain dual-read shadow-parity qualification with zero shadow side effects

r[kiln2.rising_tide.shadow_parity_qualification] `kiln-conformance` MUST enforce a fail-closed Phase 2 shadow-parity qualification check comparing independent legacy `kiln` shadow snapshots against live `kiln2` (`kiln-domain` + `kiln-aspen-actors` + `kiln-projections`) via `differential-execution-core` across all five parity domains—claims exclusivity/cap=6/atomic `holder.host` transfer, 4-stage host drain with FDB/Raft quorum/`Uncertain` halt, Vein/Octet/strict-3-axiom/Ban-5 merge train, all 21 Cockpit GUI DTO contracts, and isolated `shadow/*` namespace execution with `external_write_count == 0` over the >= 72-hour soak window—emitting a deterministic BLAKE3 qualification receipt with mandatory non-empty `non_claims` while preserving `<= 8` workspace crates, `<= 12_000` shipped prod LOC, and 0 CVEs / 0 `deny.toml` ignores.

#### Scenario: Zero-drift five-domain shadow soak with zero external writes emits admitted qualification receipt

r[kiln2.rising_tide.shadow_parity_qualification.accepted]
- GIVEN pairwise `differential-execution-core` observations from independent legacy `kiln` and live `kiln2` backends across claims, host drains, merge-train gates, and Cockpit GUI DTOs with zero `MismatchPath` divergences, `shadow/*` namespace isolation (`external_write_count = 0`), a >= 72-hour soak attestation, and non-empty `non_claims`
- WHEN `kiln-conformance` evaluates the Phase 2 shadow-parity qualification gate
- THEN it MUST admit the qualification report and emit a deterministic BLAKE3 receipt digest recording all five parity domains as passed.

#### Scenario: Injected parity drift, non-zero shadow write, or missing non_claims fails closed

r[kiln2.rising_tide.shadow_parity_qualification.rejected]
- GIVEN an injected divergence in any of the five parity domains (such as admitting a seventh claim, ignoring an `Uncertain` drain halt, drifting a Cockpit DTO field, or recording `external_write_count > 0` in `shadow/*`) or an empty `non_claims` list
- WHEN `kiln-conformance` evaluates the Phase 2 shadow-parity qualification gate
- THEN admission MUST fail closed with a concrete `MismatchPath` or shadow-isolation / `E_RTM_MISSING_NON_CLAIMS` violation and MUST NOT emit an admitted qualification receipt.

### Requirement: Non-substitutable dual-track `chaoscontrol-explore` VM and multi-host physical qualification

r[kiln2.rising_tide.chaoscontrol_vm_and_multihost_evidence] `kiln-conformance` MUST enforce dual-track Rising-Tide qualification requiring both (1) `chaoscontrol-explore` deterministic VM fault-injection evidence (`deterministic_chaoscontrol_vm` provenance exercising network partitions, Raft leader crashes, clock skew, and mid-drain host faults with replayable seeds verifying claim exclusivity, monotonic fencing, and fail-closed `Uncertain` halts) and (2) independent physical-cluster qualification (`fresh_physical_host` provenance across `min_distinct_physical_hosts >= 2` distinct `physical_host_id` and `routable_address` endpoints validated through `host-control-core` and `artifact-binding-core`). Provenance classes MUST remain strictly non-substitutable (`deterministic_chaoscontrol_vm`, `fresh_physical_host`, `hermetic_local_vm`, `cassette_replay`, and `loopback_unit` MUST NEVER substitute for one another), every envelope and stage MUST carry non-empty `non_claims`, and zero forbidden shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`) MAY appear.

#### Scenario: Concurrent `chaoscontrol-explore` VM and two-host physical evidence passes dual-track qualification

r[kiln2.rising_tide.chaoscontrol_vm_and_multihost_evidence.accepted]
- GIVEN a passing `PromotionProfile::ChaosControlVm` evidence bundle with `deterministic_chaoscontrol_vm` provenance, replayable fault-injection seeds, clean direct binaries, and non-empty `non_claims` paired with a passing `PromotionProfile::FleetMultiHost` evidence bundle with `fresh_physical_host` provenance across at least two distinct physical hosts and routable addresses
- WHEN `kiln-conformance` evaluates `DualTrackQualificationGate`
- THEN both tracks MUST validate with zero Rising-Tide violations and yield an admitted dual-track qualification verdict with a deterministic BLAKE3 digest.

#### Scenario: Provenance cross-substitution, below-floor host count, or shell glue fails closed

r[kiln2.rising_tide.chaoscontrol_vm_and_multihost_evidence.rejected]
- GIVEN a dual-track qualification bundle that substitutes `deterministic_chaoscontrol_vm`, `hermetic_local_vm`, `cassette_replay`, or `loopback_unit` for `fresh_physical_host`, duplicates a single physical host/address, omits the `chaoscontrol-explore` track, omits `non_claims`, or invokes `bash`/`python3`
- WHEN `kiln-conformance` evaluates `DualTrackQualificationGate`
- THEN admission MUST fail closed with `E_RTM_PROVENANCE_SUBSTITUTION`, `E_RTM_CASSETTE_REPLAY_NOT_FRESH`, `E_RTM_LOOPBACK_UNIT_NOT_FRESH`, `E_RTM_SAME_HOST_SUBSTITUTION`, `E_RTM_MISSING_NON_CLAIMS`, or `E_RTM_SHELL_GLUE_FORBIDDEN`.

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

### Requirement: Live two-host Mantle-native Aspen Multi-Raft, `aspen-vault`, and Track A/B dual-track greenfield qualification

r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification] Direct greenfield Phase 2 qualification MUST operate healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` instances across `>= 2` distinct physical hosts (`britton-desktop` and `aspen3`, zero Nix, deployed strictly from Mantle-native static `x86_64-unknown-linux-musl` binaries under `/mantle/store` with `nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, and `NRestarts == 0`), bound to live replicated Aspen Multi-Raft consensus and `aspen-vault`. Qualification MUST drop any dependency on broken/leaderless legacy `kiln-fleet` differential parity soaks and instead enforce non-substitutable dual-track Rising-Tide evidence combining Track A live `/dev/kvm` `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`) with Track B `fresh_physical_host >= 2`, mandatory non-empty `non_claims`, passing `mneme check docs/architecture.mneme --strict --json`, and all `kiln2` Day-0 ceilings (`<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores `ignore = []`, zero Python/POSIX).

#### Scenario: Live two-host Mantle-native Aspen cluster paired with passing Track A `chaoscontrol-explore` admits greenfield qualification

r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification.accepted]
- GIVEN healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` running on both `britton-desktop` and `aspen3` from `/mantle/store` static `x86_64-unknown-linux-musl` binaries (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, `NRestarts == 0`), passing live `/dev/kvm` Track A `chaoscontrol-explore` evidence (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`), mandatory non-empty `non_claims`, and passing `mneme check docs/architecture.mneme --strict --json`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` and `kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh-physical-host` execute
- THEN both gates MUST emit deterministic BLAKE3 receipts confirming `greenfield_qualified = true`, `promoted = true`, `fresh_physical_host >= 2`, `chaoscontrol_vm_passed = true`, and exit `0`.

#### Scenario: Single-host collapse, service restart, unreachable Aspen/vault service, Nix/SQLite artifact, failing Track A, or provenance substitution fails closed

r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification.rejected]
- GIVEN a qualification receipt or live host probe reporting fewer than 2 distinct physical hosts or duplicate routable addresses, `NRestarts > 0`, a non-`/mantle/store` or Nix-linked binary (`nix_invocations > 0` or `nix_store_elf_refs_remaining > 0`), an unreachable `molten.service` / `molten-fabric.service` / `aspen-vault.service`, local SQLite usage, missing or failing Track A `chaoscontrol-explore` evidence (`bugs_found > 0` or `exit_code != 0`), empty `non_claims`, or `cassette_replay` / VM provenance substitution
- WHEN `checks/shadow-convergence/verify.nu --strict --json` or `kiln2 rising-tide-check` evaluates the evidence
- THEN admission MUST fail closed with explicit violation diagnostics and non-zero exit without marking `greenfield_qualified = true`.

### Requirement: Live five-domain Aspen-native cross-host functional verification and dual-track qualification digest

r[kiln2.rising_tide.five_domain_aspen_native_qualification] Track B live greenfield qualification MUST prove live cross-host Multi-Raft consensus and replication across `>= 2` physical hosts (`britton-desktop` and `aspen3`) for all five `kiln2` native domains without consulting broken legacy `kiln-fleet`: (1) `claims` acquire/touch/renew/transfer/release lifecycle plus fail-closed overlap rejection, (2) `host_drains` FSM transitions plus fail-closed `Uncertain` halt, (3) `merge_train` proof-carrying admission, (4) `cockpit_gui_dtos` 17-type Kamacite `COCKPIT_DTO_SCHEMA_BLAKE3` pinning and monotonic stream progression, and (5) `cairn_lifecycle` DAG ingestion. The verified five-domain functional receipt (`evidence/phase2-greenfield-five-domain-functional.json`) MUST be paired with non-substitutable Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`) evidence and mandatory non-empty `non_claims` in `evidence/phase2-dual-track-qualification.json` to emit a deterministic BLAKE3 qualification digest admitted by `kiln2 cutover-gate`, while maintaining `<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), zero local SQLite, zero Nix, and zero Python/POSIX.

#### Scenario: Passing five-domain cross-host functional proof paired with Track A `chaoscontrol-explore` emits an admitted qualification digest

r[kiln2.rising_tide.five_domain_aspen_native_qualification.accepted]
- GIVEN `evidence/phase2-greenfield-five-domain-functional.json` recording live cross-host Multi-Raft consensus and replication passes across all five `kiln2` native domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos` with exact 17-type `COCKPIT_DTO_SCHEMA_BLAKE3` stream monotonicity, and `cairn_lifecycle`) on both `britton-desktop` and `aspen3` with `NRestarts == 0`, paired with passing live `/dev/kvm` Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`) evidence and non-empty `non_claims`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` emits `evidence/phase2-dual-track-qualification.json` and its BLAKE3 qualification digest is supplied to `kiln2 cutover-gate`
- THEN `five_domain_functional_pass` MUST be `true`, `verify.nu` MUST exit `0`, and `kiln2 cutover-gate` MUST admit the Phase 2 qualification digest with zero functional or provenance violations.

#### Scenario: Any failing or omitted native domain, schema/monotonicity drift, or missing Track A `chaoscontrol-explore` evidence fails closed

r[kiln2.rising_tide.five_domain_aspen_native_qualification.rejected]
- GIVEN a greenfield functional receipt where any of the five domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, or `cairn_lifecycle`) fails or is omitted, fails cross-host replication verification, accepts overlapping claims or skips `Uncertain` halt, breaks `COCKPIT_DTO_SCHEMA_BLAKE3` or stream cursor monotonicity, omits or fails Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found > 0` or `exit_code != 0`), or omits `non_claims`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` or `kiln2 cutover-gate` evaluates the qualification bundle
- THEN admission MUST fail closed (`five_domain_functional_pass = false` / `admitted = false`) with explicit domain or provenance diagnostics and exit non-zero without emitting an admitted Phase 2 qualification digest.

### Requirement: Automated dual-track Lattice HIL canary and ChaosControl promotion stage

r[kiln2.rising_tide.automated_hil_canary_and_chaoscontrol_stage] Every production-bound Cairn candidate in `OnixResearch/kiln2` MUST be promoted through automated Lattice durable pipeline stages declared under `deploy/` and validated by `contracts/ouroboros-contracts.ncl` (`NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry`, `NonEmptyStringArray`) that execute BOTH strictly non-substitutable verification tracks:
- **Track A (`deterministic_chaoscontrol_vm`)**: live KVM `chaoscontrol-explore` deterministic fault injection binding real candidate-identity kernel and initrd BLAKE3 digests (`Blake3Hex64::parse_non_placeholder_wire`) to a clean `chaoscontrol.run-summary.v1` campaign (`bugs_found == 0`, `distinct_failing_assertions == 0`, `liveness_gaps_count == 0`, `assertion_catalog_status == "accepted"`).
- **Track B (`fresh_physical_host >= 2`)**: Mantle-native static `x86_64-unknown-linux-musl` canary rollout via `onix deploy` strictly from `/mantle/store` (`nix_invocations == 0`, zero local SQLite, zero Python/POSIX) onto `>= 2` distinct physical hosts verified by live `scripts/shadow_soak_probe.nu` 5-domain differential parity (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle` all `match`, `NRestarts == 0`, `external_write_count == 0`).

The pipeline MUST forbid mock, loopback, or `cassette_replay` substitution for either track, MUST trigger immediate Merkle generation rollback (`onix activate --rollback`) on any canary activation fault, restart, write-isolation breach, or 5-domain parity divergence, and MUST uphold all `kiln2` invariants (`<= 8` crates, `<= 12_000` shipped prod LOC, `--pure-core` on `kiln-projections`, `deny.toml` `ignore = []` + `[bans]` `ed25519-dalek:<3.0.0` and `curve25519-dalek:<5.0.0`, `0` CVEs, `0` Octet/Vein/schema drift findings, and mandatory non-empty `non_claims`).

#### Scenario: Production-bound Cairn passing live KVM ChaosControl and two-host Mantle canary parity is promoted cleanly

r[kiln2.rising_tide.automated_hil_canary_and_chaoscontrol_stage.accepted]
- GIVEN a production-bound Cairn candidate validated by `contracts/ouroboros-contracts.ncl` whose Track A live KVM `chaoscontrol-explore` run succeeds cleanly with real candidate-identity kernel and initrd BLAKE3 digests (`bugs_found == 0`, `distinct_failing_assertions == 0`, `liveness_gaps_count == 0`), AND whose Track B Mantle static-musl canary deployed via `onix deploy` from `/mantle/store` onto `>= 2` distinct physical hosts (`nix_invocations == 0`) passes live `scripts/shadow_soak_probe.nu` `5/5` domain parity with `NRestarts == 0`, `external_write_count == 0`, verified `onix activate --rollback` generation retention, and non-empty `non_claims`
- WHEN the Lattice HIL promotion stage evaluates both Track A and Track B verdicts via `kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh_physical_host`
- THEN the stage MUST admit promotion (`promoted = true`), retain the rollback Merkle generation pointer, and exit `0` with zero provenance or invariant violations.

#### Scenario: Mock/cassette substitution, single-host collapse, or 5-domain parity divergence fails closed and triggers Merkle rollback

r[kiln2.rising_tide.automated_hil_canary_and_chaoscontrol_stage.rejected]
- GIVEN a Cairn candidate whose Track A run substitutes mock/loopback/`cassette_replay` fixtures or fails any ChaosControl invariant, OR whose Track B canary targets `< 2` distinct physical hosts, invokes Nix or a non-`/mantle/store` binary, records `NRestarts > 0` or `external_write_count > 0`, or exhibits any diverged domain (`< 5/5`) in `scripts/shadow_soak_probe.nu`
- WHEN the Lattice HIL promotion stage evaluates the candidate
- THEN promotion MUST fail closed (`promoted = false`, non-zero exit), invoke `onix activate --rollback` to restore the prior verified Merkle generation on affected canary hosts, and record explicit violation diagnostics without advancing the Cairn wave.

### Requirement: Zero-theater BLAKE3 HIL receipt chain and live `kiln2 cutover-gate` verification

r[kiln2.rising_tide.zero_theater_hil_receipt_chain] Every automated HIL canary rollout and `chaoscontrol-explore` campaign MUST be cryptographically bound into an immutable receipt bundle under `evidence/` (`evidence/factory-hil-canary-receipt.json` and `evidence/factory-rising-tide-chain.json`) whose digests all satisfy `Blake3Hex64::parse_non_placeholder_wire` (forbidding synthetic 16-char repeated-hex placeholder digests and malformed wire prefixes). Every receipt bundle MUST include mandatory non-empty `non_claims`, `nix_invocations == 0`, zero hardcoded user or host path prefixes, explicit Track A candidate-identity and run-summary digests, explicit Track B `/mantle/store` binary digest, distinct physical host observations, 5-domain `scripts/shadow_soak_probe.nu` parity receipt digest, and Merkle rollback verification state, and MUST pass live fail-closed verification through `kiln2 cutover-gate`, `mneme check docs/architecture.mneme --strict --json`, `cargo deny check advisories`, `cargo deny check bans`, and `nu scripts/vein_octet_precommit.nu all`.

#### Scenario: Non-placeholder BLAKE3 HIL receipt bundle passes live `kiln2 cutover-gate` admission

r[kiln2.rising_tide.zero_theater_hil_receipt_chain.accepted]
- GIVEN `evidence/factory-hil-canary-receipt.json` and `evidence/factory-rising-tide-chain.json` binding real `Blake3Hex64::parse_non_placeholder_wire`-valid Track A ChaosControl candidate-identity/run-summary digests and Track B `/mantle/store` multi-host 5-domain parity and rollback digests, with mandatory non-empty `non_claims`, `nix_invocations == 0`, zero hardcoded host paths, and passing `deny.toml` (`ignore = []`) and Octet/Vein/Mneme checks
- WHEN `kiln2 cutover-gate` verifies the receipt bundle live
- THEN admission MUST succeed (`admitted = true`, exit `0`) emitting a deterministic aggregate BLAKE3 receipt digest with zero schema, provenance, or hygiene findings.

#### Scenario: Placeholder digest, hardcoded host path, Nix invocation, or empty `non_claims` fails `kiln2 cutover-gate` closed

r[kiln2.rising_tide.zero_theater_hil_receipt_chain.rejected]
- GIVEN an HIL receipt bundle containing any synthetic repeated-hex placeholder digest rejected by `Blake3Hex64::parse_non_placeholder_wire`, any hardcoded user/host path prefix, `nix_invocations > 0`, missing Track A or Track B linkage, empty `non_claims`, or stale unverified digests
- WHEN `kiln2 cutover-gate` or `contracts/ouroboros-contracts.ncl` evaluates the receipt bundle
- THEN verification MUST fail closed (`admitted = false`, non-zero exit) citing the exact digest, path, provenance, or `non_claims` violation without admitting cutover or promotion.
