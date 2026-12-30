## Context

Wave 20 (`2026-12-30-iroh-aspen-native-wave20`) completes `kiln2`'s migration from legacy SSH/TCP/ad-hoc local glue to a fully Iroh 1.5.0 and Aspen-native operational stack. All four pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) remain strictly I/O-free (`#![no_std]` where applicable); all QUIC networking, UDS `SO_PEERCRED` verification, Prolly/CAS retention sweeps, compute reservations, and world-witness promotions live strictly at the `crates/kiln-cli` edge and in pure-Nushell (`scripts/*.nu`) operator wrappers.

## Decisions

### Decision: Native Iroh 1.5.0 ALPN multiplexing for Raft (`/onix/kiln2-raft/1`) and Control Plane (`/onix/kiln2-ctrl/1`)

**Choice:** Terminate Raft replication streams on ALPN `/onix/kiln2-raft/1` and fleet administrative RPCs on ALPN `/onix/kiln2-ctrl/1` using Iroh 1.5.0 mutual-authenticated QUIC endpoints, exposed to operators via `kiln2 iroh-rpc`. Every incoming stream authenticates the remote Ed25519 `EndpointId` against an explicit peer allowlist before decoding framed payloads, rejecting unknown peers, wrong ALPNs, oversized frames, or digest mismatches fail closed.

**Rationale:** Separating consensus replication (`/onix/kiln2-raft/1`) from operator control-plane RPCs (`/onix/kiln2-ctrl/1`) prevents administrative traffic from starving Raft heartbeats while eliminating SSH keys, bastion tunnels, and unauthenticated TCP ports across hosts.

### Decision: Root-reachability mark-and-sweep GC for Aspen Prolly/CAS (`scripts/kiln2_prolly_gc.nu`)

**Choice:** Implement `scripts/kiln2_prolly_gc.nu` to compute the transitive reachable object set from active Aspen world roots, recent rollback checkpoints within a bounded retention window, and active Bao lease pins before sweeping unreachable orphaned blocks. Default to safe dry-run inspection unless explicit apply authorization is passed, and fail closed if root enumeration is incomplete or corrupted.

**Rationale:** Unbounded Prolly/CAS growth exhausts host disks during continuous self-build and replication, whereas naive time-based deletion risks breaking active world roots or pinned Bao artifacts. Reachability-first GC with bounded retention guarantees safety and disk predictability.

### Decision: Kernel `unix_peercred` UDS audit and pure-Nushell UDS client (`scripts/kiln2_uds_proxy.nu`)

**Choice:** Enforce kernel-supplied `SO_PEERCRED` (`unix_peercred`) UID/GID/PID checks on `kiln2`'s local UDS control-plane listener, emitting structured audit entries for every admitted and denied connection, and provide `scripts/kiln2_uds_proxy.nu` as the zero-POSIX local socket client/bridge.

**Rationale:** Localhost TCP sockets cannot distinguish calling OS users on multi-user or multi-service hosts. Kernel `SO_PEERCRED` binds local control-plane authorization to unforgeable process credentials without bearer token files on disk.

### Decision: Live `molten compute reserve` execution wrapper (`scripts/kiln2_compute_exec.nu`) and immutable world-witness promotion (`scripts/kiln2_world_promote.nu`)

**Choice:** Route heavy build/audit workloads through `scripts/kiln2_compute_exec.nu`, which acquires a bounded `molten compute reserve` lease before execution and unconditionally releases the lease on normal exit or error. Perform live world state transitions exclusively via `scripts/kiln2_world_promote.nu`, which verifies the candidate world-witness BLAKE3 root, enforces strictly monotonic generation progression, records the previous verified root for single-step rollback, and emits a receipt with non-empty `non_claims`.

**Rationale:** Explicit compute reservations prevent fleet hosts from thrashing under concurrent swarm builds, while content-addressed world-witness promotion makes every deployment atomic, auditable, and immediately reversible.

## Risks / Trade-offs

- **Iroh 1.5.0 dependency surface and CVE/LOC ceilings**: Upgrading or wiring Iroh 1.5.0 ALPN handlers in `crates/kiln-cli` must not introduce advisories or exceed `12_000` shipped prod LOC. Mitigation: keep ALPN framing minimal and verify `cargo deny check advisories` (`ignore = []`) and `repo_invariants` before merge.
- **False-positive GC sweeping live roots**: A partial root snapshot during GC could mistakenly classify live Prolly nodes as unreachable. Mitigation: fail closed if any world root or lease table cannot be read completely, require explicit apply flag, and retain a bounded rollback window.
- **Compute lease leaks on abrupt failure**: If a wrapped workload fails mid-run, leaked reservations could starve future jobs. Mitigation: enforce bounded TTLs on `molten compute reserve` plus deterministic release in Nushell `try`/`catch` cleanup paths.
- **Rollback divergence after world promotion**: Rolling back without verifying the target witness digest could restore corrupted state. Mitigation: `scripts/kiln2_world_promote.nu` verifies the target BLAKE3 root and monotonic witness lineage before switching active pointers.
