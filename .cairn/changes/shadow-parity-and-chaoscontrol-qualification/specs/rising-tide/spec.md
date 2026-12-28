## ADDED Requirements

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
