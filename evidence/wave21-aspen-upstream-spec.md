# Wave 21 Upstream Aspen Specification & Handoff

- **Target repository:** `brittonr/aspen`
- **Coordination fence:** `claim-000015` (`antigravity-aspen-51be670d`, `brittonr/aspen .`) — respected strictly **read-only**; zero mutations made in `aspen`.
- **Consumer:** `kiln2` (and `deny.toml`-enforced OnixResearch fleet consumers).
- **Status:** Ready for upstream implementation once `claim-000015` releases.

---

## Improvement 1: Emit Host Capacity & Views Directly in `/run/molten/compute-offer.v1.json`

### Motivation
`kiln2`'s placement layer (`aspen_compute_placement.nu`) currently parses `/run/molten/compute-offer.v1.json`, which only projects accelerator GRES descriptors (`FleetComputeOfferV1`). Adding host CPU/RAM/storage/cgroup-delegation capacity and advertised `views` directly into the atomically published offer eliminates subprocess spawns (`molten compute offers` / `df` / `nproc` / `free`) from `kiln2`.

### Exact Upstream Targets (Line-Numbered)
1. **Sysfs/Host Snapshot (`crates/molten-compute-capacity/src/native/discovery/raw.rs`):**
   - `HostSysfsSnapshot` (`L92-L108`): add bounded optional fields `free_storage_mib: Option<u64>` (from `statvfs` on the compute work root) and `cgroup_v2_delegated: bool` (checking `/sys/fs/cgroup` unified hierarchy + writable delegated subtree).
   - `collect_live_host_snapshot` (re-exported at `crates/molten-compute-capacity/src/native/discovery.rs:32`): populate both fields fail-closed (defaulting `cgroup_v2_delegated: false`, `free_storage_mib: None` if unreadable).
2. **Inventory Model (`crates/molten-compute-capacity/src/native/discovery/model.rs`):**
   - `HostAcceleratorInventory` (`L210-L220`): already carries `cpu: CpuTopology` (`logical_cores`, `physical_cores` at `L47-L54`) and `memory: MemoryInventory` (`total_bytes`, `available_bytes`, `free_bytes` at `L58-L65`). Add `free_storage_mib: u64` and `cgroup_v2_delegated: bool` (or a `HostCapacitySummary` struct) populated by `probe_from_snapshot`.
3. **Wire Schema Struct (`crates/molten-compute-capacity/src/native/discovery/catalog/types.rs`):**
   - `FleetComputeOfferV1` (`L135-L145`): add fields (preserving backward-compatible defaults or bumping additive fields in `molten.compute.offer.v1` with coordinated `kiln-adapter-*` serde updates):
     - `pub free_cpu_cores: u32`
     - `pub free_memory_mib: u64`
     - `pub total_memory_mib: u64`
     - `pub free_storage_mib: u64`
     - `pub cgroup_v2_delegated: bool`
     - `pub views: Vec<FleetComputeViewSummary>` (projecting `view.id`, `view.granularity`, `view.backing_pools`, and `view.is_grouping_enforced` from `molten_core::compute_capacity::Offer::views`).
4. **Pure Projection (`crates/molten-compute-capacity/src/native/discovery/catalog/render.rs`):**
   - `project_fleet_gres_offer` (`L138-L161`) and `to_fleet_gres_offer_json` (`L168-L177`): accept `&molten_core::compute_capacity::Offer` (or `&[molten_core::compute_capacity::View]` plus active reservation deductions from `ComputeReservationLedger`) alongside `&HostAcceleratorInventory` so `free_cpu_cores`, `free_memory_mib`, `total_memory_mib`, `free_storage_mib`, `cgroup_v2_delegated`, and `views` are projected purely and deterministically.
5. **Fail-Closed Validation & Compact JSON Encoder (`crates/molten-compute-capacity/src/native/discovery/catalog/wire.rs`):**
   - `FleetComputeOfferV1::validate` (`L12-L85`): enforce `free_memory_mib <= total_memory_mib`, `total_memory_mib <= MAX_FLEET_VRAM_MIB`, bounded `views.len() <= MAX_FLEET_ACCELERATORS`, and bounded view/pool IDs via `is_bounded_text` (`L178-L180`).
   - `FleetComputeOfferV1::to_json_string` (`L89-L156`): emit `"free_cpu_cores"`, `"free_memory_mib"`, `"total_memory_mib"`, `"free_storage_mib"`, `"cgroup_v2_delegated"`, and `"views":[...]` deterministically within `MAX_FLEET_OFFER_BYTES` (65,536 bytes, `catalog.rs:27`).
6. **Periodic Daemon Publisher (`crates/molten-cli/src/cli/ops/compute/serve.rs`):**
   - `ServeRuntime::run_tick` (`L137-L190`, specifically `L166-L174`): pass `&probed.offer` (and active ledger deductions from `self.agent.ledger()` at `L155-L164`) into `project_fleet_gres_offer(...)` before `publish_compute_offer_atomic(&args.offer_path, &offer_bytes)` (default path `DEFAULT_COMPUTE_OFFER_PATH = "/run/molten/compute-offer.v1.json"` in `crates/molten-node-host/src/scheduler/mod.rs:29`).
   - `ComputeAgent::tick_publish` (`crates/molten-node-host/src/scheduler/agent.rs:67-L126`): already records `offer.views.len()` at `L108` and reaps expired reservations at `L77`; expose remaining-capacity deduction helper on `ComputeReservationLedger` so `free_cpu_cores` / `free_memory_mib` reflect live reservations.

---

## Improvement 2: `no-reqwest` Direct-QUIC Feature (`noq` + `iroh-base`) in `molten-raft-runtime`

### Motivation
`crates/molten-raft-runtime/Cargo.toml:22` unconditionally depends on `iroh = "1.5.0"`, which transitively pulls `reqwest` (forbidden by `deny.toml` in `kiln2` and other strict OnixResearch consumers). For direct-QUIC LAN/loopback clusters (`MeshRelayPolicy::Disabled`), `molten-raft-runtime` only needs Ed25519 peer identities (`iroh-base`) and raw QUIC streams (`noq`), with zero HTTP/relay client stack.

### Exact Upstream Targets (Line-Numbered)
1. **Cargo Features (`crates/molten-raft-runtime/Cargo.toml`):**
   - Add feature flags:
     ```toml
     [features]
     default = ["iroh-relay"]
     iroh-relay = ["dep:iroh"]
     no-reqwest = ["dep:noq", "dep:iroh-base"]
     ```
   - Mark `iroh = { version = "1.5.0", optional = true }` (`L22`) and add optional `noq` + `iroh-base` dependencies so `--no-default-features --features no-reqwest` compiles with zero `reqwest` in `cargo tree`.
2. **Deterministic Identity Derivation (`crates/molten-raft-runtime/src/protocol/credential.rs`):**
   - `ClusterKey::derive_iroh_secret_key` (`L39-L46`) and `ClusterKey::derive_iroh_endpoint_id` (`L50-L52`): switch return types from `iroh::SecretKey` / `iroh::EndpointId` to `iroh_base::SecretKey` / `iroh_base::PublicKey` (which `iroh` re-exports from `iroh-base`), keeping `IROH_KEY_DOMAIN` (`L11`) bit-identical across both features.
3. **Relay Policy Gating (`crates/molten-raft-runtime/src/network/proxy.rs`):**
   - Gate `MeshRelayPolicy::validate` (`L46-L66`) and `MeshRelayPolicy::to_iroh_relay_mode` (`L69-L77`) on `#[cfg(feature = "iroh-relay")]`.
   - Under `#[cfg(all(feature = "no-reqwest", not(feature = "iroh-relay")))]`, fail closed in `bind_with_relay_policy` if `MeshRelayPolicy::SelfHosted { .. }` is passed (`RuntimeError::Config("relay roaming requires iroh-relay feature")`).
4. **Transport Endpoint & Stream Framing Abstraction (`crates/molten-raft-runtime/src/network/`):**
   - `src/network/listen.rs` (`L49-L179`): extract a thin internal `QuicEndpoint` / `QuicConnection` / `QuicSendStream` / `QuicRecvStream` adapter module with two `#[cfg]` backends:
     - `iroh-relay`: existing `iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)` (`L76-L87`).
     - `no-reqwest`: direct `noq::Endpoint` bound to `bind_addr` with rustls Ed25519 peer verification pinned to `allowed_senders: BTreeMap<iroh_base::PublicKey, String>` (`L147-L148`) and identical ALPNs (`MESH_POOL_ALPN`, `RAFT_RUNTIME_ALPN` from `src/network.rs:24-27`).
   - `src/network/framing.rs` (`L27-L98`), `src/network/lanes.rs` (`L77-L236`), `src/network/io.rs` (`L25-L155`), `src/network/endpoint.rs` (`L5-L12`): swap concrete `iroh::endpoint::{Connection, SendStream, RecvStream, Incoming}` / `iroh::Endpoint` for the internal adapter types so framing (`write_uni_frame`, `send_bi_with_digest_ack`, `write_framed`, `read_framed_bounded`), connection pooling, and BLAKE3 MAC/digest-ACK verification remain 100% shared.
5. **Verification Gate:**
   - `cargo tree -p molten-raft-runtime --no-default-features --features no-reqwest | rg reqwest` must exit non-zero (zero matches).
   - Both quorum tests in `crates/molten-raft-runtime/src/tests/quorum.rs` (`L49`, `L138`) must pass under both default (`iroh-relay`) and `--no-default-features --features no-reqwest`.

---

## Improvement 3: `molten compute exec --lease <id> -- <cmd>` and Immediate `molten compute release --lease <id>`

### Motivation
`molten compute reserve` (`crates/molten-cli/src/cli/ops/compute/reserve.rs`) creates a durable `PersistedReservation` and optional cgroup v2 leaf, but operators and `kiln2` currently have no CLI subcommands to execute a bounded command inside an active lease's cgroup/device-env isolation or immediately release a lease and tear down its cgroup before `valid_until` expires.

### Exact Upstream Targets (Line-Numbered)
1. **CLI Subcommand Enum & Args (`crates/molten-cli/src/cli/ops/compute/args.rs`):**
   - `ComputeCommand` (`L3-L12`): add two variants:
     - `Exec(ComputeExecArgs)` — `--lease <ALLOCATION_ID>`, `--state-root <PATH>`, optional `--cgroup-root <PATH>`, optional `--host-id <ID>`, `--json`, and trailing `#[arg(last = true, required = true)] command: Vec<String>`.
     - `Release(ComputeReleaseArgs)` — `--lease <ALLOCATION_ID>`, `--state-root <PATH>`, optional `--cgroup-root <PATH>`, optional `--host-id <ID>`, `--json`.
   - Validate `--lease` via existing `validate_cli_id` (`L87-L98`).
2. **Command Dispatch (`crates/molten-cli/src/cli/ops/compute/mod.rs`):**
   - `run` (`L32-L39`): wire `ComputeCommand::Exec(args)` and `ComputeCommand::Release(args)` to new `exec.rs` / `release.rs` modules (or handlers in `reserve.rs`).
3. **Ledger Schema & Cgroup Path Persistence (`crates/molten-cli/src/cli/ops/compute/ledger.rs`):**
   - `PersistedReservation` (`L12-L21`): add `#[serde(default)] pub cgroup_name: Option<String>` and `#[serde(default)] pub env_vars: std::collections::BTreeMap<String, String>` (populated in `persist_reservation_ledger` at `reserve.rs:131-L162` from `plan.cgroup_name` and `plan.env_vars`), so `exec` and `release` can locate the exact materialized cgroup leaf and device env vars deterministically without re-guessing.
4. **Immediate Release & Cgroup Teardown (`release.rs` + existing primitives):**
   - Load unexpired reservations via `load_live_reservations_readonly` (`ledger.rs:77-L93`).
   - Fail closed if `--lease` is not found in the ledger (or support idempotent receipt if already retired).
   - Replay active reservations into `LiveComputeActuator::from_probed` (`reserve.rs:98-L111`) and invoke `ComputeBackendPort::release` (`crates/molten-compute-capacity/src/native/enforcer/lifecycle.rs:190-L209`), which calls `teardown_active` and `molten_node_host::compute_agent::host_fs::teardown_cgroup_v2` (`crates/molten-node-host/src/scheduler/cgroup.rs:96-L139`).
   - Remove the released record from the ledger and atomically republish via `persist_live_reservations` (`ledger.rs:95-L114`).
   - Emit structured JSON receipt (`allocation_id`, `released: true`, `cgroup_removed: bool`, `backend_ref`) when `--json` is set.
5. **Lease-Scoped Execution (`exec.rs`):**
   - Load `--lease` from `<state-root>/compute-reservations.json` via `load_live_reservations_readonly` (`ledger.rs:77-L93`); fail closed if missing, expired (`valid_until <= now_epoch`), or host-mismatched.
   - Reconstruct/verify the isolation plan (`plan.cgroup_name`, `plan.env_vars`).
   - If `--cgroup-root` is provided, verify symlink-safety (`is_valid_cgroup_leaf` at `cgroup.rs:9-L15`, no symlink ancestors) and enroll the child PID into `<cgroup_root>/<cgroup_name>/cgroup.procs` before exec (or via `pre_exec` / `molten-node-host` boundary helper so `unsafe_code = "forbid"` is preserved in `molten-cli`).
   - Inject `plan.env_vars` (e.g., `ROCR_VISIBLE_DEVICES` / `CUDA_VISIBLE_DEVICES` / `TT_VISIBLE_DEVICES`) into the child `Command`, enforce remaining lease TTL (`valid_until - now_epoch`) as an upper wall-clock bound, propagate exit status cleanly, and never mutate the lease on exit (caller invokes `molten compute release --lease <id>` explicitly).
