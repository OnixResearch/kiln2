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
