## Phase 1: Real Iroh 1.5.0 QUIC Raft Replication (`/onix/kiln2-raft/1`)

- [x] [serial] Implement native Iroh 1.5.0 mutual-authenticated QUIC Raft replication on ALPN `/onix/kiln2-raft/1` in `crates/kiln-cli` with explicit peer `EndpointId` allowlist enforcement, bounded framed messages, BLAKE3 payload integrity checks, and fail-closed rejection on untrusted peers or transport downgrade linked to r[kiln2.triad_native.wave20_iroh_quic_raft_replication].

## Phase 2: Prolly/CAS Root Reachability & Bounded Retention GC (`scripts/kiln2_prolly_gc.nu`)

- [x] [parallel] Implement `scripts/kiln2_prolly_gc.nu` to enumerate live Aspen world roots, active Bao lease pins, and bounded retention checkpoints, compute transitive Prolly/CAS reachability, sweep unreachable orphans only when explicitly authorized, and fail closed on incomplete root enumeration linked to r[kiln2.triad_native.wave20_prolly_cas_reachability_gc].

## Phase 3: Zero-SSH Iroh ALPN Control Plane (`/onix/kiln2-ctrl/1` + `kiln2 iroh-rpc`)

- [x] [serial] Implement the mutual-authenticated Iroh 1.5.0 control-plane ALPN `/onix/kiln2-ctrl/1` listener and `kiln2 iroh-rpc` CLI client in `crates/kiln-cli`, replacing SSH control-plane hops with peer-allowlisted QUIC RPCs and structured JSON receipts carrying non-empty `non_claims` linked to r[kiln2.triad_native.wave20_zero_ssh_iroh_control_plane].

## Phase 4: `unix_peercred` UDS Control-Plane Audit & Local Socket Client (`scripts/kiln2_uds_proxy.nu`)

- [x] [parallel] Enforce kernel `unix_peercred` (`SO_PEERCRED`) UID/GID/PID authorization and structured audit logging on local UDS control-plane sockets in `crates/kiln-cli` and ship `scripts/kiln2_uds_proxy.nu` for zero-POSIX local UDS access linked to r[kiln2.triad_native.wave20_unix_peercred_uds_control_plane].

## Phase 5: Live Aspen `molten compute reserve` Execution Wrapper (`scripts/kiln2_compute_exec.nu`)

- [x] [parallel] Implement `scripts/kiln2_compute_exec.nu` wrapping workload execution in live `molten compute reserve` bounded capacity leases with deterministic cleanup on success or failure and fail-closed admission on exhausted capacity or invalid TTL bounds linked to r[kiln2.triad_native.wave20_live_aspen_compute_reserve_exec].

## Phase 6: Aspen World-Witness Immutable Promotion & Rollback (`scripts/kiln2_world_promote.nu`)

- [x] [parallel] Implement `scripts/kiln2_world_promote.nu` for content-addressed Aspen world-witness promotion and verified single-step rollback with BLAKE3 root verification, monotonic generation checks, and non-empty `non_claims` receipts linked to r[kiln2.triad_native.wave20_aspen_world_witness_promotion].

## Phase 7: Cairn Spec, Mneme Architecture Ratification & Live Adversarial Audit

- [x] [parallel] Author Wave 20 Cairn change specs under `.cairn/changes/2026-12-30-iroh-aspen-native-wave20/` and ratify all six Wave 20 Iroh 1.5.0 / Aspen-native invariants in `docs/architecture.mneme`, passing `cairn validate --root . --strict` with 0 issues and `mneme check docs/architecture.mneme --strict --json` with `consistent: true` and 0 diagnostics linked to r[kiln2.triad_native.wave20_iroh_quic_raft_replication], r[kiln2.triad_native.wave20_prolly_cas_reachability_gc], r[kiln2.triad_native.wave20_zero_ssh_iroh_control_plane], r[kiln2.triad_native.wave20_unix_peercred_uds_control_plane], r[kiln2.triad_native.wave20_live_aspen_compute_reserve_exec], and r[kiln2.triad_native.wave20_aspen_world_witness_promotion].
- [x] [serial] Execute post-deploy live adversarial verification across all six Wave 20 phases and record the signed, non-placeholder audit bundle with honest non-empty `non_claims` in `evidence/wave20-iroh-aspen-native-receipt.json` linked to r[kiln2.triad_native.wave20_iroh_quic_raft_replication], r[kiln2.triad_native.wave20_prolly_cas_reachability_gc], r[kiln2.triad_native.wave20_zero_ssh_iroh_control_plane], r[kiln2.triad_native.wave20_unix_peercred_uds_control_plane], r[kiln2.triad_native.wave20_live_aspen_compute_reserve_exec], and r[kiln2.triad_native.wave20_aspen_world_witness_promotion].
