## Context

`crates/kiln-aspen-actors` compiles `kiln-domain` SDLC state machines (`ClaimRegistry`, `HostDrainState`, `MergeGateVerdict`) onto Aspen's `#![no_std]` Preserves dataspace (`molten-dataspace-core`) and Multi-Raft partition router (`molten-raft-core`). Today, `actor.rs` and `partitions.rs` hand-encode two control-plane state machines that Aspen already supplies as dedicated `#![no_std]` + `#![forbid(unsafe_code)]` functional kernels:

1. **Fast-Path Claim Admission (`molten-fastpath-core`)**: Non-conflicting narrow claim mutations on `SdlcPartition::Claims` (`MultiRaftGroupId::KilnFleet`) can be classified for commutativity and admitted through `molten-fastpath-core`'s bounded acceleration descriptor, conflict-classifier charter, and dual-path identity tether (`acceleration::{compose, charter, tether, ledger, helm}`, `commute`, `succession`), emitting deterministic fast-path receipts carrying explicit `non_claims` while falling back fail-closed to full Multi-Raft consensus under any hazard.
2. **Host-Drain & Service Lifecycle FSM (`molten-service-fsm-core`)**: `SdlcDataspaceActor` currently drives `HostDrainState` stage transitions, drain supervision halts, and Preserves assertion receipts inline. Delegating lifecycle phases, supervisor restart/cleanup watchdogs, service roster manifests, and node FSM transition receipts to `molten-service-fsm-core::{fsm, phases, watchdog, roster}` standardizes canonical BLAKE3 transition receipts and reduces duplicated actor boilerplate.

## Decisions

### Decision: Restrict fast-path admission strictly to non-conflicting narrow `claims` operations with fail-closed Multi-Raft fallback

**Choice:** Wire `molten-fastpath-core` (`default-features = false`) into `crates/kiln-aspen-actors` behind an explicit `ClaimsFastPathClassifier` implementing the conflict-classifier contract (`commute` / `acceleration::charter`) bound to `SdlcPartition::Claims` `(group_id, profile, generation, group_binding_ref)`. Admit fast-path execution ONLY for narrow, non-overlapping claim commands (`!is_whole_repo`, disjoint scopes, stable partition view, active leader generation) and return a deterministic `FastPathClaimReceipt` with canonical BLAKE3 digest and non-empty `non_claims`. Any scope overlap, whole-repo `.` claim, `TransferClaimHost` cross-host migration, partition generation mismatch, or Raft Section 4.1 membership reconfiguration MUST fail closed to full Multi-Raft consensus (`FastPathFallbackReason`) without emitting a fast-path admission receipt.

**Rationale:** Preserves linearizable claim exclusivity and monotonic fencing tokens while allowing disjoint narrow agent claims to benefit from Aspen's verified fast-path model without ever relaxing whole-repo `.` or reconfiguration safety barriers.

### Decision: Delegate host-drain and service lifecycle transitions to `molten-service-fsm-core`

**Choice:** Map `HostDrainPlan` stages (`CordonHost`, `TransferRaftLeaders`, `EvacuateGuests`, `TransferAgentClaims`, `StopPinnedWorkloads`, `VerifyEvacuation`) and actor service supervision onto `molten-service-fsm-core::{fsm, phases, watchdog, roster}`. Emit canonical BLAKE3 transition receipts carrying `fsm` phase digests and mandatory non-empty `non_claims`. On any Raft quorum breach, watchdog supervision failure, restart-budget exhaustion, or `DrainStageStatus::Uncertain` observation, transition fail-closed into `DrainOutcome::HaltedUncertain` and refuse `EvacuatedReadyForMaintenance`.

**Rationale:** Replaces bespoke drain transition bookkeeping in `actor.rs` with Aspen's canonical service FSM kernel, yielding net subtractive shipped production LOC and guaranteeing byte-identical canonical BLAKE3 transition receipts across `kiln2` and Aspen.

### Decision: Preserve `#![no_std]` + `alloc` and `--pure-core` purity in `kiln-aspen-actors`

**Choice:** Depend on `molten-fastpath-core` and `molten-service-fsm-core` with `default-features = false` (never enabling `test-fixtures` in production dependencies), keep zero filesystem/network/clock/Tokio/Iroh/Redb imports, and verify `cargo check -p kiln-aspen-actors --no-default-features --locked` and `cargo-octet guard --pure-core` on every build.

**Rationale:** `kiln-aspen-actors` is one of `kiln2`'s 4/7 `--pure-core` crates and must execute deterministically inside `chaoscontrol-explore` and Aspen's logical-time dataspace without ambient side effects.

## Risks / Trade-offs

- **Accidental fast-path admission during partition reconfiguration or contention**: If the conflict classifier misses hierarchical prefix overlaps (e.g., `crates` vs `crates/kiln-domain`) or an in-flight Raft Section 4.1 membership change, dual claims could commit out of order. Mitigation: reuse `ClaimScope::overlaps` inside the `molten-fastpath-core` conflict classifier, unconditionally route whole-repo `.` claims and non-stable views (`succession`) to full Multi-Raft consensus, and cover every hazard with negative-DENY tests.
- **`test-fixtures` feature leakage from `molten-fastpath-core`**: Enabling `test-fixtures` in production builds would expose `ExperimentalLoopbackHarness`. Mitigation: forbid `test-fixtures` in `crates/kiln-aspen-actors/Cargo.toml` and assert `is_loopback_harness` remains disabled in production profile checks.
- **Shipped LOC compression vs adapter overhead**: Wrapping two new kernels could add verbose conversion code if not carefully factored. Mitigation: collapse inline drain-stage transition and claim-dispatch tables in `actor.rs` directly onto `molten-service-fsm-core` and `molten-fastpath-core` records and verify net negative LOC delta against the `<= 12_000` shipped prod LOC ceiling.
