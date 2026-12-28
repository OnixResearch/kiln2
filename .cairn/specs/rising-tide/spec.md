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
