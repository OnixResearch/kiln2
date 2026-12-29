# Triad Native Specification

## Purpose

Defines the `triad-native` capability for `OnixResearch/kiln2`: Mantle-native build and store hygiene (zero Nix), Lattice-native typed Nickel workflow orchestration (zero GitHub Actions YAML), Aspen (Molten)-native Multi-Raft and Preserves dataspace execution (zero SQLite and zero custom Raft), and Day-0 workspace crate, CVE, and hygiene ceilings enforced by `kiln-conformance`.

## Requirements

### Requirement: Mantle-native store and zero-Nix project manifest

r[kiln2.triad_native.mantle] `OnixResearch/kiln2` MUST declare its canonical store prefix as `/mantle/store` across `mantle.ncl` (`mantle.native-project.v1`), `mantle-project.ncl`, `mantle.lock`, and `mantle.devshell.ncl` with `nix_invocations_allowed = 0`, `flake_nix_forbidden = true`, `CARGO_INCREMENTAL = "0"`, `mantle-rustc-wrapper` CA build integration, and non-empty explicit `non_claims` on every declared check target. The repository MUST contain zero `flake.nix` files, zero `flake.lock` files, and zero `nix` CLI invocations.

#### Scenario: Mantle-native manifest and repository pass zero-Nix conformance

r[kiln2.triad_native.mantle.accepted]
- GIVEN `mantle.ncl` declaring `store_prefix = "/mantle/store"`, `nix_invocations_allowed = 0`, `flake_nix_forbidden = true`, and a repository tree free of Nix flake files
- WHEN `kiln-conformance::verify_mantle_native_manifest` and `find_forbidden_nix_files` run
- THEN conformance MUST succeed with zero findings
- AND `kiln2 triad-status` MUST report `mantle: "native"` and `store_prefix: "/mantle/store"`.

#### Scenario: Nix flake file or tampered mantle.ncl fails conformance closed

r[kiln2.triad_native.mantle.rejected]
- GIVEN a repository containing `flake.nix` or `flake.lock`, or a `mantle.ncl` setting `store_prefix = "/nix/store"`, `nix_invocations_allowed = 1`, or `flake_nix_forbidden = false`
- WHEN Mantle-native conformance validation executes
- THEN validation MUST fail closed citing the forbidden Nix file or invariant breach.

### Requirement: Lattice-native typed Nickel workflows and strict lint enforcement

r[kiln2.triad_native.lattice] All CI verification, pre-commit hygiene, host drain evacuation, and Ouroboros workflows MUST be authored as typed Nickel contracts under `workflows/*.ncl` (`pre-commit.ncl`, `ci-verify.ncl`, `host-drain-evacuate.ncl`, `ouroboros-bootstrap.ncl`, `ouroboros-self-heal.ncl`, `ouroboros-rollout.ncl`) with zero `.github/workflows` YAML files. Every workflow MUST pass `lattice pre-commit nickel-check --eval`, `lattice lint <workflow> --strict`, and deterministic branch/DAG compilation in `kiln-lattice-compiler` with zero forbidden shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`, `#!/bin/sh`).

#### Scenario: Typed Nickel workflows pass strict Lattice lint and deterministic compilation

r[kiln2.triad_native.lattice.accepted]
- GIVEN all six canonical Nickel workflow contracts under `workflows/*.ncl` with zero `.github/workflows` YAML files and zero shell-glue commands
- WHEN `lattice lint --strict`, `verify_lattice_native_workflows`, and `verify_ouroboros_workflows` execute
- THEN every workflow MUST pass strict lint and contract evaluation cleanly
- AND `kiln2 triad-status` MUST report `lattice: "native"` with all six canonical workflows registered.

#### Scenario: GitHub Actions YAML or shell-glue workflow command fails closed

r[kiln2.triad_native.lattice.rejected]
- GIVEN a `.github/workflows/*.yml` file or a Nickel workflow command invoking `bash`, `sh`, `python3`, or a `#!/bin/sh` shebang
- WHEN `verify_lattice_native_workflows` or `find_forbidden_shell_glue_in_workflow` executes
- THEN conformance MUST reject the workflow fail closed citing the forbidden YAML or shell-glue line.

### Requirement: Aspen (Molten)-native Multi-Raft partitions and Preserves dataspace

r[kiln2.triad_native.aspen] `OnixResearch/kiln2` MUST run its SDLC state over Aspen (`molten`) using `aspen.ncl` (`molten.kiln2-runtime.v1`), Preserves canonical packed dataspace encoding (`preserves-packed-canonical-v1`), logical-time-only actors, `wasm_policy_wasi_forbidden = true`, `local_sqlite_forbidden = true`, and `custom_raft_forbidden = true`. `kiln-aspen-actors::SdlcPartitionRouter` MUST isolate the four canonical SDLC Multi-Raft partitions (`claims` -> `MultiRaftGroupId::KilnFleet`, `host-drains` -> `Custom(101)`, `merge-train` -> `Custom(102)`, `cairn-changes` -> `Custom(103)`) by `(group_id, profile, generation, group_binding_ref)` and enforce Raft Section 4.1 dynamic reconfiguration barriers and quorum intersection.

#### Scenario: Four Multi-Raft partitions enforce strict routing isolation and quorum intersection

r[kiln2.triad_native.aspen.accepted]
- GIVEN an `SdlcPartitionRouter` initialized for a valid `cluster_id`, dynamic `RaftEngineProfile`, and positive `generation`
- WHEN envelopes are validated for each of the four `SdlcPartition`s and Raft Section 4.1 single-server membership changes are proposed
- THEN each partition MUST map bijectively to its dedicated `MultiRaftGroupId` and `blake3:` `group_binding_ref`
- AND every admitted membership transition MUST satisfy the commit barrier and quorum intersection (`quorum(C_old) + quorum(C_new) > |C_old U C_new|`).

#### Scenario: Cross-partition bleed, static dynamic-membership mutation, or SQLite/custom Raft fails closed

r[kiln2.triad_native.aspen.rejected]
- GIVEN an envelope carrying a mismatched `group_id`, `profile`, `generation`, or `group_binding_ref`, a dynamic membership mutation on a static Raft profile, or an `aspen.ncl` setting `local_sqlite_forbidden = false` or `custom_raft_forbidden = false`
- WHEN `SdlcPartitionRouter::validate_envelope`, `propose_membership_change`, or `check_aspen_ncl_invariants` runs
- THEN validation MUST fail closed with a typed `PartitionError` or `ConformanceError`.

### Requirement: Day-0 workspace crate, CVE, and production Rust hygiene ceilings

r[kiln2.triad_native.day0_ceilings] The `OnixResearch/kiln2` workspace MUST uphold all Day-0 architectural and supply-chain ceilings enforced by `kiln-conformance`: at most 8 workspace crates (`MAX_WORKSPACE_CRATES = 8`), zero CVEs and zero ignored advisories (`deny.toml` `ignore = []`, `yanked = "deny"`), zero forbidden legacy crates (`rusqlite`, `openssl-sys`, `git2`, `libpijul`, `serde_yaml`, `reqwest`) in `Cargo.toml` and `Cargo.lock`, zero `ssh://` URLs in `Cargo.lock`, zero `.py` or `.sh` scripts, zero `unsafe` keywords, zero `std::os::unix`, zero `.split_at(`, zero bug-class `#[allow(clippy::...)]` suppressions, zero `env!("CARGO_MANIFEST_DIR")` in production Rust, and pure `#![no_std]` compilation for `kiln-domain` and `kiln-aspen-actors`.

#### Scenario: Workspace satisfies Day-0 crate count, supply-chain, and hygiene ratchets

r[kiln2.triad_native.day0_ceilings.accepted]
- GIVEN the 8-crate `OnixResearch/kiln2` workspace with `deny.toml` `ignore = []` and clean production Rust sources
- WHEN `kiln-conformance::audit_workspace`, `cargo deny check advisories`, and `--no-default-features` checks on `kiln-domain` and `kiln-aspen-actors` run
- THEN all audits MUST pass with `<= 8` crates, `0` CVEs, `0` ignores, and `0` hygiene violations.

#### Scenario: Supply-chain ignore, forbidden crate, SSH lockfile URL, or bug-class suppression fails closed

r[kiln2.triad_native.day0_ceilings.rejected]
- GIVEN a workspace exceeding 8 crates, a `deny.toml` listing any ignored advisory ID, a `Cargo.lock` referencing `rusqlite` or `git+ssh://`, or a production Rust file containing `unsafe`, `std::os::unix`, `.split_at(`, or `#[allow(clippy::indexing_slicing)]`
- WHEN `kiln-conformance` repo-invariant checks run
- THEN the conformance suite MUST fail closed reporting every violating file or rule.

### Requirement: Zero cross-language schema drift across Rust, TypeScript, and Lean 4

r[kiln2.triad_native.schema_parity] All shared `kiln2` domain and projection schemas (`ClaimScope`, `FleetDisruptionBudget`, `CockpitSnapshotEnvelope`, `FleetStatusView`, `ClaimsSummaryView`, `MergeTrainRow`, `MergeTrainStatusView`) MUST maintain exact structural field parity across Rust, TypeScript (`contracts/cockpit-gui-dto/index.d.ts`), and Lean 4 (`verification/vermilion/*.lean`) so that `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` exits `0` with zero drifted schema groups.

#### Scenario: Aligned Rust, TypeScript, and Lean 4 schemas pass Vein schema-drift check

r[kiln2.triad_native.schema_parity.accepted]
- GIVEN matching field names and compatible canonical types across `crates/kiln-projections/src/`, `contracts/cockpit-gui-dto/index.d.ts`, and `verification/vermilion/*.lean`
- WHEN `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` and `nu contracts/cockpit-gui-dto/test_drift.nu` execute
- THEN both gates MUST exit `0` with zero drifted schema groups and passing Lean 4 proofs.

#### Scenario: Missing or renamed field in TypeScript or Lean 4 fails schema-drift closed

r[kiln2.triad_native.schema_parity.rejected]
- GIVEN a renamed or missing field in `contracts/cockpit-gui-dto/index.d.ts` or `verification/vermilion/*.lean` relative to its canonical Rust definition
- WHEN `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` executes
- THEN the check MUST exit non-zero naming the drifted schema group and mismatched fields.

### Requirement: Typed Aspen Multi-Raft transport binding and Lattice Cairn DAG dispatch

r[kiln2.triad_native.live_aspen_lattice_dispatch] `kiln-aspen-actors` MUST emit deterministic Preserves-packed Multi-Raft transport frames tagged by `(group_id, profile, generation, group_binding_ref)` for all four SDLC partitions while remaining `#![no_std]` and free of ambient clocks or direct I/O, and `kiln-lattice-compiler` MUST bind compiled Cairn execution DAGs to content-addressed submission envelopes validated against `aspen.ncl`.

#### Scenario: Partition transport frame and compiled Cairn DAG envelope validate cleanly

r[kiln2.triad_native.live_aspen_lattice_dispatch.accepted]
- GIVEN a valid `SdlcPartitionRouter` envelope and a compiled Cairn verification DAG for an active change
- WHEN transport frame encoding and Lattice submission envelope validation execute
- THEN both MUST succeed deterministically with `#![no_std]` purity preserved and zero `cargo-octet guard --pure-core` findings.

#### Scenario: Mismatched partition binding or ambient I/O fails closed

r[kiln2.triad_native.live_aspen_lattice_dispatch.rejected]
- GIVEN a transport frame with a mismatched `group_binding_ref` or stale generation, or any ambient clock/I/O call inside `kiln-aspen-actors`
- WHEN validation or `cargo-octet guard --pure-core` runs
- THEN admission MUST fail closed without dispatching to Raft or Lattice.

### Requirement: Pure-core deterministic Cockpit projection stream framing and bounded cursor resumption

r[kiln2.triad_native.cockpit_projection_stream] `kiln-projections` MUST remain a pure-core crate (4/7 pure-core crates: zero persistence, zero network I/O, zero ambient clocks, zero `unsafe`, zero bug-class lint suppressions, within the `<= 8` workspace crate and `<= 12_000` shipped prod LOC ceilings) and MUST project consecutive `SdlcDataspaceSnapshot` transitions together with `CompiledWorkflow`, `MnemeIncidentSignal`, and `RisingTideReceiptSummary` inputs into deterministic `CockpitStreamFrame` values carrying `contract_schema`, `identity_scheme` (`kamacite-preserves-packed-canonical-v2`), pinned `schema_blake3`, `frame_digest`, strictly monotonic `sequence`, `prev_state_digest` chaining, and bounded watch-ring resumption (`<= 4096` events matching `MAX_WATCH_RING_EVENTS`).

#### Scenario: Monotonic Aspen snapshot progression emits deterministic chained Cockpit stream frames

r[kiln2.triad_native.cockpit_projection_stream.accepted]
- GIVEN two consecutive valid `SdlcDataspaceSnapshot` values with non-empty `cluster_id`, strictly increasing `sequence`, matching `prev_state_digest`, and optional Lattice workflow, incident, and Rising-Tide receipt slices
- WHEN `kiln-projections` projects an initial snapshot frame and subsequent incremental `CockpitStreamFrame` delta
- THEN both frames MUST be byte-for-byte deterministic with canonical `frame_digest` values, valid `DrainStatusView` and `FleetStatusView` payloads, and zero `cargo-octet guard --pure-core` findings.

#### Scenario: Stale sequence, broken state-digest chain, excessive cursor gap, or ambient I/O fails closed

r[kiln2.triad_native.cockpit_projection_stream.rejected]
- GIVEN a projection stream transition with empty `cluster_id`, a non-increasing `sequence`, a `prev_state_digest` mismatch against the prior cursor, a cursor gap exceeding `4096` events without full-snapshot resync, or any ambient clock/filesystem/network call inside `crates/kiln-projections/src/`
- WHEN stream frame projection or `cargo-octet guard --pure-core` executes
- THEN projection MUST fail closed with a typed `ProjectionError` (or pure-core guard violation) without emitting a stream frame.

### Requirement: Lossless Kamacite Preserves v2 TypeScript DTO parity for live Cockpit stream contracts

r[kiln2.triad_native.cockpit_dto_stream_parity] Every live Cockpit stream and operator view type exposed by `crates/kiln-projections/src/{cockpit,views}.rs` (`CockpitStreamCursor`, `CockpitStreamDelta`, `CockpitStreamFrame`, `DrainProjectionRow`, `DrainStatusView`, alongside existing `CockpitSnapshotEnvelope`, `FleetStatusView`, `ClaimsSummaryView`, and `MergeTrainStatusView`) MUST be declared in `contracts/cockpit-gui-dto/schema.json`, rendered deterministically by `contracts/cockpit-gui-dto/render.ncl` via in-process `mantle eval` (zero Node/JS dependencies), and pinned identically by `COCKPIT_DTO_SCHEMA_BLAKE3` across `crates/kiln-projections/src/cockpit.rs`, `contracts/cockpit-gui-dto/index.d.ts`, and `contracts/cockpit-gui-dto/manifest.json` with zero cross-language schema drift.

#### Scenario: Regenerated Kamacite DTO contract matches Rust projections and passes Vein schema-drift check

r[kiln2.triad_native.cockpit_dto_stream_parity.accepted]
- GIVEN aligned Rust stream and drain projection definitions in `crates/kiln-projections/src/{cockpit,views}.rs`, updated `contracts/cockpit-gui-dto/schema.json`, regenerated `index.d.ts` and `manifest.json` from `nu contracts/cockpit-gui-dto/generate.nu`, and matching `COCKPIT_DTO_SCHEMA_BLAKE3`
- WHEN `nu contracts/cockpit-gui-dto/generate.nu --check`, `nu contracts/cockpit-gui-dto/test_drift.nu`, and `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` execute
- THEN all three gates MUST exit `0` with zero drifted schema groups and byte-for-byte manifest parity.

#### Scenario: Undocumented Rust field, mismatched schema BLAKE3, or hand-edited TypeScript DTO fails closed

r[kiln2.triad_native.cockpit_dto_stream_parity.rejected]
- GIVEN a stream or view struct/enum modified in `crates/kiln-projections/src/` without regenerating `contracts/cockpit-gui-dto/`, a stale `COCKPIT_DTO_SCHEMA_BLAKE3` constant, or a manual edit to `contracts/cockpit-gui-dto/index.d.ts` or `manifest.json`
- WHEN `nu contracts/cockpit-gui-dto/generate.nu --check`, `nu contracts/cockpit-gui-dto/test_drift.nu`, or `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` executes
- THEN the gate MUST exit non-zero naming the drifted type, line diff, or mismatched digest.

### Requirement: Live JSON-RPC 2.0 MCP server with capability-gated Aspen dispatch

r[kiln2.triad_native.live_mcp_jsonrpc_server] `crates/kiln-cli` MUST expose a live JSON-RPC 2.0 MCP server (`kiln2 mcp-serve`) whose `tools/list` surface matches `describe_mcp_surface()` without duplication, serving all 11 read-only projection/gate tools without mutating cluster state and requiring a valid, domain-isolated Aspen capability token plus exact `(group_id, profile, generation, group_binding_ref)` partition routing before dispatching any mutating `SdlcCommand`. All MCP request parsing MUST enforce `#[serde(deny_unknown_fields)]`, bounded frame sizes, `secret-screen-core` screening, `#![forbid(unsafe_code)]`, zero `std::os::unix`, and strict I/O isolation so all four pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) remain I/O-free.

#### Scenario: Read-only MCP tool call and capability-authorized Aspen mutation succeed deterministically

r[kiln2.triad_native.live_mcp_jsonrpc_server.accepted]
- GIVEN a live `kiln2 mcp-serve` session receiving a valid JSON-RPC 2.0 `tools/list` request, a read-only `kiln2_status` or `kiln2_triad_status` invocation, and a mutating claim/drain command carrying a valid same-domain Aspen capability token and matching partition binding
- WHEN `mcp-serve` validates and dispatches each request
- THEN `tools/list` MUST enumerate the exact canonical descriptor set, read-only tools MUST return deterministic JSON projections without mutating state, and authorized mutations MUST emit a Preserves-packed `SdlcCommand` frame tagged with the matching `(group_id, profile, generation, group_binding_ref)`.

#### Scenario: Unknown field, missing or cross-domain capability token, secret leak, or oversized frame fails closed

r[kiln2.triad_native.live_mcp_jsonrpc_server.rejected]
- GIVEN an MCP JSON-RPC 2.0 request carrying an unknown tool name, unknown JSON field, oversized frame, secret-bearing argument, or a mutating command lacking a valid same-domain capability token (including a dev token presented to a production cluster)
- WHEN `kiln2 mcp-serve` processes the request
- THEN it MUST fail closed with a structured JSON-RPC error containing zero echoed secrets
- AND MUST NOT dispatch any `SdlcCommand` or mutate Aspen dataspace state.

### Requirement: Live Aspen/Lattice fleet CLI transport and projection server boundary

r[kiln2.triad_native.live_fleet_cli_transport] `crates/kiln-cli` MUST wire live Aspen Multi-Raft transport (`wire-live-aspen-raft-transport`), Lattice DAG submission, and live Cockpit projection streaming (`live-cockpit-projection-stream`) for `--aspen-endpoint` / `--lattice-endpoint` invocations and `kiln2 fleet-serve` strictly over `bounded-http-core` and standard portable I/O, verifying `COCKPIT_DTO_SCHEMA_BLAKE3` parity and monotonic Aspen generations on every response with zero `reqwest`, zero `rusqlite`/SQLite, zero `openssl-sys`, zero Nix, zero `.py`/`.sh` scripts, and workspace ceilings preserved (`<= 8` crates, `<= 12_000` shipped prod LOC, 0 CVEs / 0 `deny.toml` ignores).

#### Scenario: Live fleet CLI query and projection server stream verified Aspen state

r[kiln2.triad_native.live_fleet_cli_transport.accepted]
- GIVEN live Aspen and Lattice endpoints returning a valid `SdlcDataspaceSnapshot` and `CockpitSnapshotEnvelope` pinned to `COCKPIT_DTO_SCHEMA_BLAKE3`
- WHEN an operator runs `kiln2 --aspen-endpoint <url> status`, `cockpit-contract`, `triad-status`, or serves projections via `kiln2 fleet-serve`
- THEN `kiln-cli` MUST frame requests through `bounded-http-core`, verify schema-digest and generation invariants, emit the verified JSON payload, and exit with `ExitCode::SUCCESS`.

#### Scenario: Unreachable authority, stale generation, or schema-digest mismatch fails closed without empty-state fallback

r[kiln2.triad_native.live_fleet_cli_transport.rejected]
- GIVEN a live `--aspen-endpoint` or `kiln2 fleet-serve` request encountering an unreachable endpoint, a regressed/stale Aspen generation, a mismatched `COCKPIT_DTO_SCHEMA_BLAKE3`, or a non-HTTPS/disallowed destination URL
- WHEN `kiln-cli` evaluates the response or transport error
- THEN it MUST fail closed with a structured error and `ExitCode::FAILURE`
- AND MUST NEVER silently fall back to an empty in-memory `SdlcDataspaceActor` snapshot.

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

### Requirement: Pure `#![no_std]` `molten-job-dag-core` scheduling and ambient-token refusal in `kiln-lattice-compiler`

r[kiln2.triad_native.aspen_job_dag_compiler_delegation] `kiln-lattice-compiler/src/dag.rs` MUST delegate deterministic workflow DAG scheduling, acyclicity/dependency readiness planning, and ambient-token refusal checks (`AmbientTokenOrder`, typed `JobDagError`) to Aspen's `#![no_std]` `molten-job-dag-core` (`default-features = false`). Every admitted `CairnDagSubmissionEnvelope` MUST carry mandatory non-empty `non_claims`, valid `aspen.ncl` `cairn-changes` partition bindings, and zero forbidden shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`). Delegation MUST preserve `--pure-core` isolation on `kiln-lattice-compiler` (4/7 pure-core crates), `#![no_std]` + `alloc` in `kiln-domain` and `kiln-aspen-actors`, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC (targeting net subtractive compression), `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), and `0` Octet/Vein findings.

#### Scenario: Acyclic, ambient-token-free, non-shell-glue workflow compiles through `molten-job-dag-core`

r[kiln2.triad_native.aspen_job_dag_compiler_delegation.accepted]
- GIVEN a compiled Cairn, host-drain, or merge-train workflow DAG with acyclic dependencies, direct non-shell-glue executables (`kiln2`, `cargo`, `lattice`, `nu`, `mantle`), zero ambient tokens, valid `aspen.ncl` `cairn-changes` bindings, and non-empty `non_claims`
- WHEN `kiln-lattice-compiler/src/dag.rs` schedules the workflow and checks ambient tokens through `molten-job-dag-core`
- THEN it MUST emit a deterministic `SdlcExecutionDag` and content-addressed `CairnDagSubmissionEnvelope` with non-empty `non_claims`, pass `cargo-octet guard --pure-core` with `0` findings, and achieve net subtractive shipped prod LOC.

#### Scenario: Ambient token, cyclic dependency, forbidden shell glue, or missing `non_claims` fails closed with `JobDagError`

r[kiln2.triad_native.aspen_job_dag_compiler_delegation.rejected]
- GIVEN a workflow DAG containing a refused ambient token flagged by `AmbientTokenOrder`, a dependency cycle or unknown node, a forbidden shell-glue executable (`sh`, `bash`, `python3`), a mismatched `aspen.ncl` partition binding, or empty `non_claims`
- WHEN `kiln-lattice-compiler/src/dag.rs` evaluates the workflow via `molten-job-dag-core`
- THEN admission MUST fail closed mapping the typed `JobDagError` into `DagError` without emitting any `SdlcExecutionDag` or `CairnDagSubmissionEnvelope`.

### Requirement: Unified `#![no_std]` `molten-vcs-core` commit, OID, ref, COB, and CoW workspace validation across forges

r[kiln2.triad_native.aspen_vcs_core_forge_unification] `kiln-forge-github` and `kiln-forge-radicle` MUST delegate commit, tree, OID, and ref-name validation (`VcsCommit`, `VcsTree`, `VcsDigest`, `validate_git_oid`, `validate_ref_name`) and Radicle COB plus copy-on-write virtual workspace metadata (`CobRecord`, `VirtualWorkspaceLease`) to Aspen's `#![no_std]` `molten-vcs-core` (`default-features = false`), eliminating duplicate per-forge validation helpers (`0` Vein clone diagnostics) and achieving net subtractive shipped production LOC within `<= 12_000` prod LOC and `<= 8` workspace crates. Both forge crates MUST preserve `#![forbid(unsafe_code)]`, zero `git2`, zero `libpijul`, zero `reqwest`, zero `openssl-sys`, zero SQLite, zero `.py`/`.sh` glue, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), `0` Octet/Vein findings, and mandatory non-empty `non_claims` on emitted forge/qualification receipts.

#### Scenario: Valid GitHub and Radicle commits, refs, COBs, and CoW workspace metadata pass unified `molten-vcs-core` validation

r[kiln2.triad_native.aspen_vcs_core_forge_unification.accepted]
- GIVEN a valid GitHub webhook/egress payload with canonical 40-hex Git OID (`validate_git_oid`), valid ref name (`validate_ref_name`), and `VcsCommit`/`VcsTree`/`VcsDigest` metadata, alongside a valid Radicle patch/COB frame carrying a valid `CobRecord`, `VirtualWorkspaceLease`, and `AuthorizedPublicationReceipt`
- WHEN `kiln-forge-github` and `kiln-forge-radicle` validate ingress and egress records through `molten-vcs-core`
- THEN both forge crates MUST admit the records with deterministic `VcsDigest` bindings, zero duplicate OID/ref validator clones in `vein`, `0` CVEs, and `0` `deny.toml` ignores.

#### Scenario: Malformed Git OID, traversal ref name, invalid `VcsCommit`/`VcsTree`, or tampered COB/CoW metadata fails closed

r[kiln2.triad_native.aspen_vcs_core_forge_unification.rejected]
- GIVEN a GitHub or Radicle payload carrying an uppercase/truncated/non-hex Git OID, a traversal or control-byte ref name (`../`, `..`, NUL/newline), an invalid `VcsCommit` or `VcsTree` entry, an oversized or malformed Radicle `CobRecord`, or an invalid `VirtualWorkspaceLease`
- WHEN `kiln-forge-github` or `kiln-forge-radicle` validates the payload through `molten-vcs-core`
- THEN validation MUST fail closed with a typed `GithubForgeError` or `RadicleForgeError` without mutating replay ledgers or emitting outbound forge requests or `rad` egress plans.

### Requirement: Pure-core Aspen World and Prolly Merkle-diffable state projections

r[kiln2.triad_native.aspen_world_and_prolly_projections] `crates/kiln-projections` MUST map `kiln2` Ouroboros self-build channels (`ouroboros/cairn-*`), merge-train speculative batches, and incremental Cockpit state views onto Aspen's content-addressed World & Prolly spine (`molten-world-head`, `molten-world-ops`, `molten-world-commit-merge`, `molten-world-promotion`, `molten-world-witness`, `molten-prolly-map`) strictly through pure-core canonical Preserves-compatible records and wire-protocol port adapters. Projections MUST produce O(log N) Merkle-diffable Prolly state roots with deterministic BLAKE3 early-cutoff reuse and MUST gate branch promotion on monotonic parent-commit ancestry, valid `ouroboros/cairn-*` / `merge-train/*` branch isolation, an out-of-band witness attestation, and mandatory non-empty `non_claims`. `crates/kiln-projections` MUST remain `--pure-core` (zero persistence, zero network I/O, zero ambient clocks, `#![forbid(unsafe_code)]`) and MUST NEVER link `std` or CVE-flagged Aspen shell crates (`ed25519-dalek < 3.0.0` / `RUSTSEC-2026-0620`, `redb`, `iroh`) into `kiln2`, preserving `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs, and `deny.toml` `ignore = []`.

#### Scenario: Witness-backed Ouroboros channel and Prolly Merkle-diff projection succeed deterministically under pure-core bounds

r[kiln2.triad_native.aspen_world_and_prolly_projections.accepted]
- GIVEN a valid `ouroboros/cairn-*` branch-head claim and merge-train speculative batch carrying monotonic parent-commit ancestry, an out-of-band witness attestation matching the computed 64-hex BLAKE3 Prolly state root, a valid O(log N) structural diff proof against the prior Prolly root, and non-empty `non_claims`
- WHEN `crates/kiln-projections` projects the World branch promotion and incremental Cockpit state view and `cargo octet guard --pure-core`, `cargo deny check advisories`, and `repo_invariants` execute
- THEN projection MUST emit byte-for-byte deterministic Prolly root and delta digests reusing unchanged subtrees in O(log N) work, admit the witness-backed promotion projection with non-empty `non_claims`, and pass `--pure-core`, `<= 8` crates, `<= 12_000` shipped prod LOC, and `0` CVEs / `0` `deny.toml` ignores.

#### Scenario: Missing witness, broken Prolly Merkle proof, unisolated `main` branch, or ambient I/O / CVE dependency fails closed

r[kiln2.triad_native.aspen_world_and_prolly_projections.rejected]
- GIVEN a World promotion or Prolly projection request targeting `main` without branch isolation, carrying a mismatched parent commit or forged/missing witness attestation, presenting a corrupted Prolly Merkle diff proof, omitting `non_claims`, OR introducing ambient I/O/clocks into `crates/kiln-projections` or a CVE-flagged `std` Aspen shell crate / `deny.toml` ignore
- WHEN `crates/kiln-projections` projection validation, `cargo octet guard --pure-core`, or `cargo deny check advisories` executes
- THEN admission MUST fail closed with a typed projection/conformance error without emitting an admitted promotion projection or weakening `deny.toml`.

### Requirement: Deterministic Aspen World Replay and Playback parity across all five shadow domains

r[kiln2.triad_native.aspen_world_replay_and_playback_parity] `crates/kiln-conformance` MUST integrate Aspen's deterministic replay and event-log playback contracts (`molten-world-replay`, `molten-playback`) through sealed canonical replay-fixture and effect-log wire envelopes (preserving `0` CVEs, `0` `deny.toml` ignores, `<= 8` crates, and `<= 12_000` shipped prod LOC) so Phase 2 shadow-parity qualification can deterministically replay captured Multi-Raft and shadow journals across all five domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`). Every playback run MUST enforce sealed observation boundaries (zero live network/clock access), monotonic effect-log sequence and BLAKE3 digest chaining, freshness window validation, fail-closed divergence localization (`MismatchPath` + event index + journal digest), mandatory non-empty `non_claims`, and strict Rising-Tide non-substitution tagging (`EvidenceProvenanceClass::CassetteReplay`) so replay receipts MUST NEVER satisfy `fresh_physical_host` or `deterministic_chaoscontrol_vm`.

#### Scenario: Sealed five-domain Multi-Raft shadow journal replays deterministically with zero drift

r[kiln2.triad_native.aspen_world_replay_and_playback_parity.accepted]
- GIVEN a valid chained Multi-Raft and shadow journal spanning all five domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`) within its replay freshness window, carrying zero external writes (`external_write_count = 0`) and explicit non-empty `non_claims`
- WHEN `crates/kiln-conformance` replays the journal under sealed `molten-world-replay` / `molten-playback` semantics and compares projected states via `differential-execution-core`
- THEN repeated executions MUST produce identical BLAKE3 playback receipt digests with `0` domain divergences, `external_write_count = 0`, explicit `non_claims`, and provenance tagged strictly as `cassette_replay` (supplementing—never replacing—live Rising-Tide tracks).

#### Scenario: Injected journal divergence, tampered effect chain, empty `non_claims`, or Rising-Tide replay substitution fails closed

r[kiln2.triad_native.aspen_world_replay_and_playback_parity.rejected]
- GIVEN a captured shadow journal with a broken effect-log BLAKE3 chain, out-of-order sequence, expired freshness window, injected divergence in any of the five domains, empty `non_claims`, OR a Rising-Tide promotion request attempting to substitute deterministic playback (`cassette_replay`) for `fresh_physical_host` or `deterministic_chaoscontrol_vm`
- WHEN `crates/kiln-conformance` evaluates the replay or `RisingTidePromotionGate` validates promotion eligibility
- THEN evaluation MUST fail closed reporting the exact divergence path / chain error or `E_RTM_CASSETTE_REPLAY_NOT_FRESH` / `E_RTM_PROVENANCE_SUBSTITUTION` without admitting shadow parity or physical-host promotion.

### Requirement: Durable Aspen Multi-Raft runtime and mutual-authenticated Iroh QUIC fabric edge

r[kiln2.triad_native.live_molten_raft_and_fabric_edge] `crates/kiln-cli` MUST replace its ephemeral in-memory `offline_snap` loop and raw TCP peer transport with durable Multi-Raft replication (`molten-raft-runtime` supporting Raft §9.6 Pre-Vote, Raft §3.10 `TransferLeadership`, and Redb-backed hard-state, log, and BLAKE3-verified snapshot persistence with zero local SQLite) and mutual-authenticated Iroh QUIC transport (`molten-fabric-transport`) across `molten` daemon/runtime boundaries. Every emitted runtime receipt and projection response MUST carry mandatory non-empty `non_claims` and strictly uphold all `kiln2` Day-0 ceilings: `<= 8` workspace crates, `<= 12_000` shipped production Rust LOC, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), zero Nix (`mantle` only), zero Python/POSIX, `#![forbid(unsafe_code)]`, and pure-core isolation across `kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, and `kiln-projections`.

#### Scenario: Durable Multi-Raft Redb snapshot and mutual-authenticated Iroh QUIC fabric edge serve verified projections

r[kiln2.triad_native.live_molten_raft_and_fabric_edge.accepted]
- GIVEN healthy `molten.service` and `molten-fabric.service` instances operating `molten-raft-runtime` (Raft §9.6 Pre-Vote enabled, Raft §3.10 `TransferLeadership` supported, Redb hard-state/log/snapshot verified by BLAKE3, zero local SQLite) over mutual-authenticated Iroh QUIC (`molten-fabric-transport`)
- WHEN `kiln-cli` binds to the live Multi-Raft edge, replays a BLAKE3-verified Redb snapshot across a leader transfer or restart, and projects read-only `shadow-onix-prod` responses
- THEN `kiln-cli` MUST serve monotonically advancing verified snapshots with deterministic `state_digest` and `COCKPIT_DTO_SCHEMA_BLAKE3` parity, non-empty `non_claims`, `<= 8` crates, `<= 12_000` shipped prod LOC, and `0` CVEs / `0` `deny.toml` ignores.

#### Scenario: Corrupted Redb snapshot BLAKE3, unauthenticated raw TCP peer, quorum loss, or silent `offline_snap` fallback fails closed

r[kiln2.triad_native.live_molten_raft_and_fabric_edge.rejected]
- GIVEN a live `kiln-cli` runtime invocation encountering a BLAKE3 mismatch on Redb hard-state/snapshot recovery, an unauthenticated or raw TCP peer transport attempt instead of mutual-authenticated Iroh QUIC, Raft quorum loss, a regressed Aspen generation, a local SQLite backend, or a `deny.toml` ignore entry
- WHEN `kiln-cli` validates the runtime edge or `kiln-conformance` audits repository invariants
- THEN admission MUST fail closed with explicit integrity or transport violation diagnostics and non-zero exit
- AND `kiln-cli` MUST NEVER silently fall back to an ephemeral in-memory `offline_snap` state.

### Requirement: Live `aspen-vault.service` secret authority and cryptographic Phase 3 revocation receipts

r[kiln2.triad_native.live_aspen_vault_secret_authority] `crates/kiln-cli` and forge/cutover flows MUST connect to live `aspen-vault.service` (`127.0.0.1:8443`, `molten-vault-core` envelope-encrypted secret catalog) for GitHub webhook HMAC verification, bounded Ed25519 signing leases, and cryptographically verifiable Phase 3 legacy write-token revocation receipts that replace unverified CLI boolean revocation flags in `kiln2 cutover-gate`. All vault interactions MUST enforce `secret-screen-core` zero-echo hygiene and non-empty `non_claims`, MUST be ratified in `docs/architecture.mneme` passing `mneme check docs/architecture.mneme --strict --json`, and MUST be documented with Mantle-native (`mantle` only, zero Nix, zero Python/POSIX) operator commands in `docs/cutover-runbook.md`.

#### Scenario: Verified `aspen-vault` HMAC, Ed25519 signing lease, and signed revocation receipts admit forge and Phase 3 cutover flows

r[kiln2.triad_native.live_aspen_vault_secret_authority.accepted]
- GIVEN a reachable `aspen-vault.service` (`127.0.0.1:8443`) backed by `molten-vault-core` issuing verified GitHub webhook HMAC checks, a bounded Ed25519 signing lease within its effective TTL, and signed Phase 3 legacy write-token revocation receipts bound to `legacy_epoch < kiln2_epoch`, alongside a ratified `docs/architecture.mneme` and updated `docs/cutover-runbook.md`
- WHEN `kiln-cli` executes webhook verification, signing-lease retrieval, `kiln2 cutover-gate`, and `mneme check docs/architecture.mneme --strict --json`
- THEN all cryptographic checks MUST pass with zero echoed secret material, `kiln2 cutover-gate` MUST admit the transition with non-empty `non_claims` and exit `0`, and `mneme check` MUST exit `0`.

#### Scenario: Unverified boolean revocation flag, unreachable vault, invalid signature, expired lease, or Mneme drift fails closed

r[kiln2.triad_native.live_aspen_vault_secret_authority.rejected]
- GIVEN a `kiln2 cutover-gate` or forge flow attempting to assert legacy token revocation using only an unverified CLI boolean flag without an `aspen-vault`-signed revocation receipt, encountering an unreachable `aspen-vault.service`, presenting a forged/expired Ed25519 lease or mismatched `legacy_epoch`, echoing secret material, omitting `non_claims`, or failing `mneme check docs/architecture.mneme --strict --json`
- WHEN `kiln-cli` or `mneme check` evaluates the request
- THEN admission MUST fail closed with explicit violation codes (`revocation_receipt_unverified`, `vault_unavailable`, `lease_expired`, or `secret_screen_violation`) and exit non-zero without authorizing forge egress or Phase 3 single-writer activation.

### Requirement: Spec-compiled maximal conflict-free Cairn wave frontier and capability-tagged Lattice swarm dispatch

r[kiln2.triad_native.spec_compiled_wave_frontier_dispatch] `crates/kiln-lattice-compiler` and `scripts/lattice_ouroboros.nu` MUST compile maximal pairwise conflict-free Cairn waves from `cairn implementation-ready` and `.cairn/claim-units.ncl` into deterministic, capability-tagged `lattice queue` work items (`autonomous-non-tcb` for non-TCB footprints vs `tcb-human-ban5-required` for any footprint intersecting `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES`) and MUST bind `lattice implementation-attempt` / `herdr-kiln` worker execution strictly to admitted wave items. Every compiled dispatch manifest MUST validate non-placeholder BLAKE3 digests via `Blake3Hex64::parse_non_placeholder_wire`, uphold `contracts/ouroboros-contracts.ncl`, emit mandatory non-empty `non_claims`, and preserve `--pure-core` isolation on 4/7 crates (including `kiln-lattice-compiler`), `#![no_std]` on `kiln-domain`/`kiln-aspen-actors`, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, Mantle-only builds (`nix_invocations_allowed = 0`), zero Python/POSIX shell glue, and zero hardcoded host paths.

#### Scenario: Disjoint implementation-ready Cairns compile into a deterministic capability-tagged wave and bind worker execution

r[kiln2.triad_native.spec_compiled_wave_frontier_dispatch.accepted]
- GIVEN a set of `cairn implementation-ready` changes with valid non-placeholder BLAKE3 digests (`Blake3Hex64::parse_non_placeholder_wire`) and footprints mapped cleanly under `.cairn/claim-units.ncl`, containing both non-TCB changes and a change touching a frozen TCB path
- WHEN `kiln-lattice-compiler` compiles the maximal conflict-free wave frontier and `scripts/lattice_ouroboros.nu` enqueues and dispatches via `lattice queue`, `lattice implementation-attempt`, and `herdr-kiln`
- THEN the compiler MUST produce an order-independent maximal pairwise-disjoint wave manifest with non-empty `non_claims`, MUST tag non-TCB items `autonomous-non-tcb` and TCB-touching items `tcb-human-ban5-required`, MUST prevent non-TCB autonomous workers from leasing TCB items, and MUST pass `cargo-octet guard --pure-core` and `nu scripts/vein_octet_precommit.nu all` with `0` findings.

#### Scenario: Overlapping wave conflict, synthetic placeholder digest, TCB capability downgrade, or shell-glue invocation fails closed

r[kiln2.triad_native.spec_compiled_wave_frontier_dispatch.rejected]
- GIVEN a dispatch candidate set containing a synthetic repeated-hex placeholder digest, a TCB-touching Cairn tagged `autonomous-non-tcb`, a conflicting pair scheduled into the same parallel wave without serialization, an attempt to spawn a worker outside `lattice implementation-attempt`/`herdr-kiln`, or any forbidden Nix/POSIX/Python shell-glue command
- WHEN `kiln-lattice-compiler` evaluates wave compilation or `scripts/lattice_ouroboros.nu` validates dispatch admission
- THEN dispatch MUST fail closed with a typed error (never scheduling conflicting changes in the same parallel wave or downgrading TCB gating) and MUST emit zero worker launches.

### Requirement: Paired Aspen `molten-fastpath-core` narrow claim fencing and `molten-vcs-core` / `aspen-vcs-gateway` CoW worker workspaces

r[kiln2.triad_native.cow_workspace_fastpath_fencing] `crates/kiln-lattice-compiler` and `scripts/lattice_ouroboros.nu` MUST pair every dispatched worker with both (1) a verified sub-millisecond Aspen `molten-fastpath-core` narrow claim fence receipt carrying a monotonic fencing token and valid partition binding and (2) an isolated `molten-vcs-core` (`VirtualWorkspaceLease`) / `aspen-vcs-gateway` copy-on-write (CoW) worker workspace provisioned on a verified physical host (`britton-desktop`, `aspen3`, or `spark-*`) pinned to a non-placeholder BLAKE3 base digest (`Blake3Hex64::parse_non_placeholder_wire`). Any overlapping footprint (including hierarchical prefix or `shared_append` collision), unmapped `.cairn/claim-units.ncl` unit, whole-repo `.` claim in a parallel wave, stale/missing fast-path fence, or CoW workspace lease failure MUST reject fail closed before spawning any worker, emitting canonical denial diagnostics with mandatory non-empty `non_claims` while preserving `--pure-core`, `#![forbid(unsafe_code)]`, Mantle-only builds, zero shell glue, and all `kiln2` crate/LOC/CVE ceilings.

#### Scenario: Disjoint narrow fast-path fence and CoW workspace lease admit worker launch on a verified physical host

r[kiln2.triad_native.cow_workspace_fastpath_fencing.accepted]
- GIVEN an admitted wave item whose footprint maps cleanly under `.cairn/claim-units.ncl` (`unmapped_paths: []`), a live non-overlapping Aspen `molten-fastpath-core` narrow claim fence with valid `(group_id, generation, fence_token)`, and an active `molten-vcs-core` / `aspen-vcs-gateway` CoW workspace lease on `britton-desktop`, `aspen3`, or `spark-*`
- WHEN `kiln-lattice-compiler` validates the `CowWorkspaceFencePlan` and `scripts/lattice_ouroboros.nu` executes pre-spawn fencing
- THEN worker dispatch MUST succeed with a deterministic BLAKE3 fencing-and-workspace receipt carrying mandatory non-empty `non_claims`, binding the worker exclusively to its isolated CoW workspace and narrow claim fence.

#### Scenario: Overlapping footprint, unmapped unit, missing/stale fast-path fence, or failed CoW workspace rejects fail closed before worker spawn

r[kiln2.triad_native.cow_workspace_fastpath_fencing.rejected]
- GIVEN a worker dispatch request with an overlapping scope (exact or hierarchical prefix), an unmapped path absent from `.cairn/claim-units.ncl`, a whole-repo `.` scope in a parallel wave, a missing/stale/reconfigured `molten-fastpath-core` fence receipt, or an unprovisioned/refused `aspen-vcs-gateway` CoW workspace lease on `britton-desktop`, `aspen3`, or `spark-*`
- WHEN `kiln-lattice-compiler` or `scripts/lattice_ouroboros.nu` evaluates pre-spawn admission
- THEN admission MUST fail closed before spawning any `lattice implementation-attempt` or `herdr-kiln` worker, MUST emit a typed refusal diagnostic with non-empty `non_claims`, and MUST leave existing claim fences and workspaces untouched.

### Requirement: Single-pane epistemic factory projection over zero-drift Kamacite `CockpitProjectionStream`

r[kiln2.triad_native.epistemic_cockpit_factory_projection] `kiln-projections` (`crates/kiln-projections/`) and `kiln-cli` (`crates/kiln-cli/` `fleet-serve` and `mcp-serve`) MUST project live Cairn waves, Lattice orchestration rounds, durable TCB approval queues (`lattice approvals`), unmasked 5-domain physical-host shadow-parity diffs (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`), and Mneme epistemic status with mandatory non-empty `non_claims` over the zero-drift Kamacite `CockpitProjectionStream` consumed by `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`). The projection implementation MUST preserve `--pure-core` (`#![forbid(unsafe_code)]`, zero I/O, zero clocks, zero network) on `kiln-projections`, validate every wire digest via `Blake3Hex64::parse_non_placeholder_wire`, enforce `0` cross-language schema drift against `contracts/cockpit-gui-dto/` (`COCKPIT_DTO_SCHEMA_BLAKE3`), respect `contracts/ouroboros-contracts.ncl`, `deny.toml` (`ignore = []` + `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, zero local SQLite, zero Nix (`mantle` only), and zero Python/POSIX.

#### Scenario: Pure-core factory epistemic projection streams zero-drift frames to `kiln-cockpit-gui` within all ceilings

r[kiln2.triad_native.epistemic_cockpit_factory_projection.accepted]
- GIVEN a live Aspen/Lattice snapshot containing active Cairn waves, Lattice orchestration round telemetry, pending `lattice approvals` TCB queue entries, two-host 5-domain shadow-parity diffs, and Mneme epistemic verdicts with valid `Blake3Hex64::parse_non_placeholder_wire` digests and non-empty `non_claims`
- WHEN `kiln-projections` constructs a `CockpitStreamFrame` and `kiln-cli` (`fleet-serve` or `mcp-serve`) serves it to `OnixResearch/kiln-cockpit-gui` (`kiln2_shadow.rs`)
- THEN the frame MUST produce deterministic bit-for-bit BLAKE3 digests across hosts, pass `nu contracts/cockpit-gui-dto/test_drift.nu` with `0` cross-language schema drift, pass `--pure-core` and Octet/Vein checks on `kiln-projections`, and keep the workspace within `<= 8` crates and `<= 12_000` shipped prod LOC.

#### Scenario: Schema drift, pure-core impurity, placeholder digest, LOC breach, or missing `non_claims` fails closed

r[kiln2.triad_native.epistemic_cockpit_factory_projection.rejected]
- GIVEN a projection payload carrying an unknown field or mismatched `COCKPIT_DTO_SCHEMA_BLAKE3`, a repeated-hex placeholder digest rejected by `Blake3Hex64::parse_non_placeholder_wire`, empty `non_claims`, secret-bearing text, an I/O or wall-clock call inside `kiln-projections`, a masked shadow-parity divergence, or a workspace exceeding `8` crates or `12_000` shipped prod LOC
- WHEN `kiln-projections`, `kiln-cli`, `contracts/cockpit-gui-dto/test_drift.nu`, or `kiln-conformance` validates the projection
- THEN validation MUST fail closed with explicit contract, digest, purity, or ceiling diagnostics and zero unverified frames emitted.

### Requirement: Bounded capability-verified single-operator TCB steering surface

r[kiln2.triad_native.single_operator_tcb_steering_surface] `kiln-cli` (`fleet-serve` and `mcp-serve`) MUST expose a bounded, capability-verified operator steering bridge connecting `kiln-cockpit-gui` approval and rollback actions exclusively to `lattice approvals decide`, `lattice orchestration approve`, and Mantle Merkle generation rollback (`onix activate --rollback`). Every steering action MUST require an explicit, non-expired, scope-matched capability token validated against `McpTrustDomain`, an exact hash-bound proposal or generation digest validated by `Blake3Hex64::parse_non_placeholder_wire`, secret-screening via `secret_screen_core`, and bounded wire payload limits (`MAX_FLEET_HTTP_BYTES`, `MAX_MCP_FRAME_BYTES`), returning a deterministic receipt with mandatory non-empty `non_claims`. The steering bridge MUST forbid ambient write authority, MUST fail closed on read-only shadow instances (`shadow_readonly = true`), and MUST introduce zero local SQLite, zero Nix invocations (`mantle` only), zero Python/POSIX glue, zero `deny.toml` ignores (`ignore = []`), and zero Octet/Vein findings.

#### Scenario: Capability-verified operator approval or Mantle rollback action executes and emits a hash-bound receipt

r[kiln2.triad_native.single_operator_tcb_steering_surface.accepted]
- GIVEN a non-shadow `fleet-serve` or `mcp-serve` operator endpoint receiving a bounded `kiln-cockpit-gui` steering request carrying a valid, non-expired, scope-matched capability token and a `Blake3Hex64::parse_non_placeholder_wire`-valid proposal, orchestration round, or Mantle rollback generation digest with clean secret screening
- WHEN the steering bridge dispatches `lattice approvals decide`, `lattice orchestration approve`, or Mantle `onix activate --rollback` (`nix_invocations == 0`)
- THEN the bridge MUST execute only the hash-bound action, return a deterministic BLAKE3 receipt containing non-empty `non_claims`, and preserve zero ambient write authority and zero local SQLite state.

#### Scenario: Unauthenticated, wrong-scope, shadow-mode, placeholder-digest, or Nix/SQLite steering request fails closed

r[kiln2.triad_native.single_operator_tcb_steering_surface.rejected]
- GIVEN a steering request missing a capability token, presenting an expired/wrong-scope/wrong-trust-domain token, supplying a mismatched or repeated-hex placeholder digest, targeting a read-only `shadow_readonly = true` instance, exceeding wire byte bounds, containing secrets, or attempting an ambient write, local SQLite mutation, or Nix invocation
- WHEN `fleet-serve` or `mcp-serve` evaluates the steering request
- THEN the bridge MUST reject the request fail closed with zero side effects (`external_write_count == 0`), redacted error messaging, and explicit capability or boundary diagnostics.
