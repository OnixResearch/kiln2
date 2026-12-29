## Why

`crates/kiln-aspen-actors` currently carries ~2,660 lines across `actor.rs`, `partitions.rs`, `authority.rs`, and `lib.rs` that route every narrow non-conflicting claim command through uniform consensus bookkeeping and hand-manage host-drain / service lifecycle transitions and supervision halt semantics. Aspen already provides two audited `#![no_std]` + `#![forbid(unsafe_code)]` functional kernels—`molten-fastpath-core` and `molten-service-fsm-core`—that own deterministic conflict classification, fast-path admission with dual-path fallback receipts, and canonical service/host-drain FSM transitions with supervision watchdogs.

Integrating `molten-fastpath-core` and `molten-service-fsm-core` into `crates/kiln-aspen-actors` compresses duplicated actor state-machine logic toward net subtractive shipped production LOC (`<= 12_000` ceiling, `<= 8` workspace crates) while keeping `kiln-aspen-actors` strictly `#![no_std]` + `alloc` and `--pure-core` (4/7 pure-core crates), with `#![forbid(unsafe_code)]`, `0` CVEs / `0` `deny.toml` ignores (`ignore = []`), `0` Octet/Vein findings, Mantle-only builds, and mandatory non-empty `non_claims` on fast-path and transition receipts.

## What Changes

- Integrate Aspen's `#![no_std]` `molten-fastpath-core` (`commute`, `envelope`, `quorate`, `succession`, `acceleration::{charter, compose, tether, ledger, helm}`) into `crates/kiln-aspen-actors/src/{actor,partitions}.rs` to classify and admit non-conflicting narrow claim operations (`AcquireClaim`, `RecordTouched`, `RenewClaim`, `ReleaseClaim`) on the `claims` Multi-Raft partition (`CLAIMS_GROUP_ID = MultiRaftGroupId::KilnFleet`) with deterministic fast-path BLAKE3 receipts and explicit `non_claims`.
- Enforce strict fail-closed fallback from fast-path to full Multi-Raft consensus whenever contention is detected by the conflict classifier, when a claim targets whole-repo `.` scope, during `TransferClaimHost` cross-host migrations, or across Multi-Raft partition reconfiguration / view-change transitions (`succession`), ensuring zero split-brain or stale-fence admission.
- Delegate host-drain and service lifecycle state transitions (`StartDrain`, `ObserveDrainStage`, `TransferDrainClaims`, `VerifyDrainEvacuation`) in `crates/kiln-aspen-actors/src/{actor,authority}.rs` to Aspen's `#![no_std]` `molten-service-fsm-core` (`fsm`, `phases`, `watchdog`, `roster`), emitting canonical BLAKE3 transition receipts and enforcing fail-closed `Uncertain` halts on Raft quorum breaches or supervision/watchdog failures.
- Reclaim duplicated host-drain transition and claim-dispatch boilerplate inside `crates/kiln-aspen-actors/src/` so the crate achieves net subtractive shipped prod LOC compression while remaining `#![no_std]` + `alloc` and `--pure-core` with zero ambient clocks, zero I/O, Mantle-only builds, and zero shell glue.

## Impact

- **Files**: `crates/kiln-aspen-actors/Cargo.toml`, `crates/kiln-aspen-actors/src/actor.rs`, `crates/kiln-aspen-actors/src/partitions.rs`, `crates/kiln-aspen-actors/src/authority.rs`, `crates/kiln-aspen-actors/src/lib.rs` (plus workspace dependency entries in `Cargo.toml` / `Cargo.lock` during landing).
- **Invariants & Testing**:
  - `cargo check -p kiln-aspen-actors --no-default-features --locked` (`#![no_std]` + `alloc` proof)
  - `cargo test -p kiln-aspen-actors -p kiln-conformance --locked`
  - `cargo clippy -p kiln-aspen-actors --all-targets --locked -- -D warnings`
  - `cargo-octet guard --pure-core` (`0` findings across all 4/7 pure-core crates)
  - `cargo deny check advisories` (`0` CVEs, `deny.toml` `ignore = []`)
  - `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` (`0` findings)
  - `rustfmt --edition 2024 --check crates/kiln-aspen-actors/src/*.rs`
  - `nu scripts/vein_octet_precommit.nu all`
