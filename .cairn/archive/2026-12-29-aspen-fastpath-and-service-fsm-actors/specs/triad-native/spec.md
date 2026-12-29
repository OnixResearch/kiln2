## ADDED Requirements

### Requirement: Pure `#![no_std]` `molten-fastpath-core` narrow claim admission with fail-closed Multi-Raft fallback

r[kiln2.triad_native.aspen_fastpath_claim_admission] `kiln-aspen-actors` MUST integrate Aspen's `#![no_std]` `molten-fastpath-core` (`default-features = false`, without `test-fixtures`) to classify and admit non-conflicting narrow claim operations on the `claims` Multi-Raft partition (`CLAIMS_GROUP_ID = MultiRaftGroupId::KilnFleet`) with deterministic BLAKE3 fast-path receipts and mandatory non-empty `non_claims`. Any conflicting scope overlap, whole-repo `.` claim, cross-host `TransferClaimHost` migration, stale generation, or Multi-Raft partition/view transition MUST fall back fail-closed to full Multi-Raft consensus without emitting a fast-path admission receipt. Integration MUST preserve `#![no_std]` + `alloc`, `--pure-core` (4/7 pure-core crates), `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC (targeting net subtractive compression), `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), and `0` Octet/Vein findings.

#### Scenario: Non-conflicting narrow claim on stable `claims` partition admits via fast-path with deterministic receipt

r[kiln2.triad_native.aspen_fastpath_claim_admission.accepted]
- GIVEN a stable `SdlcPartition::Claims` partition binding `(group_id, profile, generation, group_binding_ref)` and a narrow, non-overlapping `SdlcCommand::AcquireClaim` or `RenewClaim` request verified as commutative by `molten-fastpath-core`
- WHEN `SdlcDataspaceActor` evaluates fast-path admission under `cargo check -p kiln-aspen-actors --no-default-features --locked`
- THEN `kiln-aspen-actors` MUST admit the narrow claim via `molten-fastpath-core`, emit a deterministic BLAKE3 fast-path receipt with non-empty `non_claims`, advance fencing tokens monotonically, and pass `cargo-octet guard --pure-core` with `0` findings.

#### Scenario: Contention, whole-repo `.` claim, or partition transition falls back fail-closed to full Multi-Raft consensus

r[kiln2.triad_native.aspen_fastpath_claim_admission.rejected]
- GIVEN a claim operation on `SdlcPartition::Claims` that overlaps an active scope, targets whole-repo `.`, initiates a `TransferClaimHost` migration, carries a mismatched `(group_id, generation, group_binding_ref)`, or arrives during an active Raft Section 4.1 reconfiguration or view-change succession
- WHEN `SdlcDataspaceActor` evaluates fast-path admission through `molten-fastpath-core`
- THEN fast-path admission MUST be rejected fail closed with a typed fallback reason routing the command strictly to full Multi-Raft consensus, without emitting a fast-path receipt or weakening claim exclusivity.

### Requirement: Pure `#![no_std]` `molten-service-fsm-core` host-drain and service lifecycle transitions

r[kiln2.triad_native.aspen_service_fsm_host_drain] `kiln-aspen-actors` MUST delegate host-drain and service lifecycle state transitions (`StartDrain`, `ObserveDrainStage`, `TransferDrainClaims`, `VerifyDrainEvacuation`) to Aspen's `#![no_std]` `molten-service-fsm-core` (`fsm`, `phases`, `watchdog`, `roster`), emitting canonical BLAKE3 transition receipts carrying mandatory non-empty `non_claims` and enforcing fail-closed `DrainOutcome::HaltedUncertain` halts upon any Raft quorum breach, `watchdog` supervision failure, restart-budget exhaustion, or `DrainStageStatus::Uncertain` observation. `kiln-aspen-actors` MUST remain `#![no_std]` + `alloc` and `--pure-core` (zero ambient clocks, zero I/O, `#![forbid(unsafe_code)]`) while achieving net subtractive shipped prod LOC compression within `<= 12_000` prod LOC, `<= 8` workspace crates, `0` CVEs / `0` `deny.toml` ignores, and `0` Octet/Vein findings.

#### Scenario: Healthy ordered host drain completes through `molten-service-fsm-core` with canonical BLAKE3 transition receipts

r[kiln2.triad_native.aspen_service_fsm_host_drain.accepted]
- GIVEN an admitted `HostDrainRequest` with healthy Raft quorum, intact `FleetDisruptionBudget`, and healthy `molten-service-fsm-core` `roster` and `watchdog` supervision state
- WHEN `SdlcDataspaceActor` advances every planned drain phase through `molten-service-fsm-core::{fsm, phases}`, transfers all host claims, and executes `VerifyDrainEvacuation`
- THEN each transition MUST emit a canonical BLAKE3 `molten-service-fsm-core` receipt with non-empty `non_claims`, `DrainOutcome::EvacuatedReadyForMaintenance` MUST be reached only after zero claims remain on the drained host, and `kiln-aspen-actors` MUST pass `--no-default-features` and `cargo-octet guard --pure-core` with net negative LOC delta.

#### Scenario: Quorum loss, supervision watchdog failure, or `Uncertain` stage halts fail closed in `HaltedUncertain`

r[kiln2.triad_native.aspen_service_fsm_host_drain.rejected]
- GIVEN a host-drain actor transition observing a Raft quorum loss, a `molten-service-fsm-core::watchdog` supervision/restart-budget failure, an out-of-order phase transition, remaining active host claims at `VerifyDrainEvacuation`, or `DrainStageStatus::Uncertain`
- WHEN `SdlcDataspaceActor` evaluates the transition through `molten-service-fsm-core`
- THEN the FSM MUST halt fail closed in `DrainOutcome::HaltedUncertain` (or return a typed `ActorError` / `DrainError`), MUST emit a canonical halt receipt with non-empty `non_claims`, and MUST NOT report `EvacuatedReadyForMaintenance`.
