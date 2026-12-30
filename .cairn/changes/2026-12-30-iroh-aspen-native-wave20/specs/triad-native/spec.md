## ADDED Requirements

### Requirement: Real Iroh 1.5.0 QUIC Raft Replication (`/onix/kiln2-raft/1`)

r[kiln2.triad_native.wave20_iroh_quic_raft_replication] `crates/kiln-cli` MUST replicate Aspen Multi-Raft frames over native Iroh 1.5.0 mutual-authenticated QUIC streams negotiated on ALPN `/onix/kiln2-raft/1`, authenticating every peer's Ed25519 `EndpointId` against an explicit peer allowlist, enforcing bounded frame lengths and BLAKE3 integrity verification, and preserving all `kiln2` Day-0 ceilings (`<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores, `#![forbid(unsafe_code)]`, zero local SQLite, zero Nix, zero Python/POSIX) with mandatory non-empty `non_claims` on emitted replication receipts.

#### Scenario: Allowlisted peer replicates verified Multi-Raft entries over Iroh 1.5.0 ALPN `/onix/kiln2-raft/1`

r[kiln2.triad_native.wave20_iroh_quic_raft_replication.accepted]
- GIVEN two `kiln2` nodes with mutual-authenticated Iroh 1.5.0 endpoints configured with each other's Ed25519 `EndpointId` in the Raft peer allowlist and listening on ALPN `/onix/kiln2-raft/1`
- WHEN the leader appends a Raft log entry or snapshot chunk and streams it over `/onix/kiln2-raft/1`
- THEN the follower MUST verify the remote `EndpointId`, ALPN `/onix/kiln2-raft/1`, frame bounds, and BLAKE3 digest, persist the replicated state durably without local SQLite, and emit a structured acknowledgement containing non-empty `non_claims`.

#### Scenario: Unlisted peer, wrong ALPN, raw TCP fallback, or corrupted frame fails closed

r[kiln2.triad_native.wave20_iroh_quic_raft_replication.rejected]
- GIVEN an inbound connection presenting an unlisted `EndpointId`, an unexpected ALPN instead of `/onix/kiln2-raft/1`, an oversized or BLAKE3-corrupted Raft payload, or a configuration attempting to downgrade Raft replication to raw unauthenticated TCP
- WHEN `kiln-cli` evaluates the connection or replication frame
- THEN `kiln-cli` MUST reject the peer fail closed with an explicit transport or integrity error code, emit zero mutated Raft state, and never silently fall back to unauthenticated TCP or ephemeral `offline_snap`.

### Requirement: Prolly/CAS Root Reachability & Bounded Retention GC (`scripts/kiln2_prolly_gc.nu`)

r[kiln2.triad_native.wave20_prolly_cas_reachability_gc] `scripts/kiln2_prolly_gc.nu` MUST perform pure-Nushell root-reachability mark-and-sweep garbage collection over Aspen Prolly/CAS storage by marking all blocks transitively reachable from live world roots, active Bao lease pins, and the configured bounded retention window before sweeping unreachable orphaned blocks. GC execution MUST default to dry-run reporting unless explicit apply mode is requested, MUST fail closed on incomplete or unreadable root sets, and MUST emit a structured GC receipt with non-empty `non_claims` and zero POSIX shell glue.

#### Scenario: Reachable world roots and active lease pins are preserved while unreachable orphans are swept

r[kiln2.triad_native.wave20_prolly_cas_reachability_gc.accepted]
- GIVEN an Aspen Prolly/CAS store containing live world roots, active Bao lease-pinned digests, checkpoints within the bounded retention window, and unreachable orphaned blocks outside the retention window
- WHEN `scripts/kiln2_prolly_gc.nu` runs root-reachability GC in dry-run or authorized apply mode
- THEN every live world root, lease-pinned digest, and retained checkpoint MUST remain intact, unreachable orphaned blocks MUST be reported (and removed only in apply mode), and the emitted receipt MUST record exact scanned/kept/swept counts alongside non-empty `non_claims`.

#### Scenario: Incomplete root enumeration, invalid retention bound, or corrupted root manifest fails closed

r[kiln2.triad_native.wave20_prolly_cas_reachability_gc.rejected]
- GIVEN a GC invocation encountering an unreadable or missing world-root index, a corrupted BLAKE3 root digest, or a non-positive/unbounded retention policy
- WHEN `scripts/kiln2_prolly_gc.nu` evaluates reachability before sweep
- THEN it MUST abort before deleting any CAS or Prolly block, exit non-zero with an explicit safety diagnostic, and leave all stored blocks untouched.

### Requirement: Zero-SSH Iroh ALPN Control Plane (`/onix/kiln2-ctrl/1` + `kiln2 iroh-rpc`)

r[kiln2.triad_native.wave20_zero_ssh_iroh_control_plane] `crates/kiln-cli` MUST expose a mutual-authenticated Iroh 1.5.0 control-plane server on ALPN `/onix/kiln2-ctrl/1` and a matching `kiln2 iroh-rpc` CLI client so remote fleet health, status, claim inspection, and administrative RPCs execute end-to-end over Iroh QUIC without invoking `ssh` or shell tunnels. Every control-plane request MUST enforce remote `EndpointId` authorization, bounded payload limits, secret-screened output, and non-empty `non_claims`.

#### Scenario: Authorized operator invokes `kiln2 iroh-rpc` over ALPN `/onix/kiln2-ctrl/1` without SSH

r[kiln2.triad_native.wave20_zero_ssh_iroh_control_plane.accepted]
- GIVEN a running `kiln2` node serving ALPN `/onix/kiln2-ctrl/1` with an allowlisted operator `EndpointId` and zero SSH transport configured
- WHEN an operator executes `kiln2 iroh-rpc` targeting the remote node's `EndpointId` with a valid bounded control-plane request
- THEN the server MUST authenticate the peer `EndpointId`, execute the RPC without spawning `ssh`, and return a structured secret-screened JSON response containing non-empty `non_claims`.

#### Scenario: Unauthorized `EndpointId`, wrong ALPN, oversized payload, or unknown RPC method fails closed

r[kiln2.triad_native.wave20_zero_ssh_iroh_control_plane.rejected]
- GIVEN a `kiln2 iroh-rpc` request from an unlisted `EndpointId`, arriving on a mismatched ALPN, exceeding the maximum control-plane frame size, or requesting an unrecognized or forbidden RPC method
- WHEN the `/onix/kiln2-ctrl/1` handler processes the stream
- THEN the server MUST deny the request fail closed with an explicit authorization or framing error code, execute no state change, and record an audit denial without echoing secret material.

### Requirement: `unix_peercred` UDS Control-Plane Audit & Local Socket Client (`scripts/kiln2_uds_proxy.nu`)

r[kiln2.triad_native.wave20_unix_peercred_uds_control_plane] `crates/kiln-cli`'s local UDS control-plane socket MUST verify kernel-provided `unix_peercred` (`SO_PEERCRED`) UID, GID, and PID credentials on every accepted connection against an explicit authorized-UID policy, emit structured audit records for both admitted and denied callers, and pair with `scripts/kiln2_uds_proxy.nu` as a pure-Nushell local UDS client/proxy with zero POSIX shell glue and `#![forbid(unsafe_code)]`.

#### Scenario: Authorized local UID connects via `scripts/kiln2_uds_proxy.nu` and passes `unix_peercred` audit

r[kiln2.triad_native.wave20_unix_peercred_uds_control_plane.accepted]
- GIVEN a local `kiln2` UDS control-plane socket enforcing `unix_peercred` UID allowlisting and an authorized local user invoking `scripts/kiln2_uds_proxy.nu`
- WHEN the client sends a bounded control-plane request over the UDS path
- THEN `kiln-cli` MUST verify kernel `SO_PEERCRED` UID/GID/PID, emit a structured `admitted` audit event carrying caller UID/PID, and return the secret-screened response with non-empty `non_claims`.

#### Scenario: Unauthorized UID, missing socket permissions, or unreadable peer credentials fails closed

r[kiln2.triad_native.wave20_unix_peercred_uds_control_plane.rejected]
- GIVEN a local UDS connection from an unauthorized UID, a world-writable/insecure socket path, or a transport where `unix_peercred` cannot be extracted
- WHEN `kiln-cli` evaluates the connection
- THEN `kiln-cli` MUST close the connection immediately fail closed, emit a structured `denied` audit event with caller identity metadata, and execute zero control-plane actions.

### Requirement: Live Aspen `molten compute reserve` Execution Wrapper (`scripts/kiln2_compute_exec.nu`)

r[kiln2.triad_native.wave20_live_aspen_compute_reserve_exec] `scripts/kiln2_compute_exec.nu` MUST acquire a live bounded `molten compute reserve` capacity lease (specifying explicit CPU, memory, and finite TTL bounds) prior to executing wrapped build or verification commands, release the reservation deterministically on both normal exit and error paths, fail closed when capacity is unavailable or bounds are invalid, and emit a structured execution receipt with non-empty `non_claims` and zero POSIX shell glue.

#### Scenario: Bounded `molten compute reserve` lease admits workload and releases deterministically

r[kiln2.triad_native.wave20_live_aspen_compute_reserve_exec.accepted]
- GIVEN a reachable Aspen `molten` compute scheduler with available capacity and valid positive CPU, memory, and TTL arguments
- WHEN an operator runs a direct non-shell command through `scripts/kiln2_compute_exec.nu`
- THEN the wrapper MUST acquire a live `molten compute reserve` lease ID, execute the wrapped command, deterministically release the reservation upon completion, and emit a structured receipt containing the lease ID, exit status, duration, and non-empty `non_claims`.

#### Scenario: Exhausted cluster capacity, invalid TTL/resource bounds, or failed reservation fails closed

r[kiln2.triad_native.wave20_live_aspen_compute_reserve_exec.rejected]
- GIVEN an exhausted Aspen compute pool, an unreachable `molten` scheduler, or a request with zero/negative/unbounded TTL or resource specifications
- WHEN `scripts/kiln2_compute_exec.nu` attempts to reserve capacity
- THEN the wrapper MUST refuse to run the wrapped command, exit non-zero with an explicit capacity or validation error code, and never bypass `molten compute reserve` to run unreserved workloads.

### Requirement: Aspen World-Witness Immutable Promotion & Rollback (`scripts/kiln2_world_promote.nu`)

r[kiln2.triad_native.wave20_aspen_world_witness_promotion] `scripts/kiln2_world_promote.nu` MUST promote and roll back Aspen world states exclusively via content-addressed BLAKE3 world-witness roots with strictly monotonic generation fencing, pre-promotion digest verification, recorded previous-root rollback pointers, and structured JSON receipts carrying mandatory non-empty `non_claims` and zero placeholder hex digests.

#### Scenario: Verified candidate world-witness promotes atomically and rolls back cleanly to prior verified root

r[kiln2.triad_native.wave20_aspen_world_witness_promotion.accepted]
- GIVEN a live Aspen world at generation `G` with verified BLAKE3 root `R_prev` and a candidate world-witness at generation `G + 1` with verified non-placeholder BLAKE3 root `R_next`
- WHEN `scripts/kiln2_world_promote.nu` promotes `R_next` and subsequently executes a verified rollback to `R_prev`
- THEN promotion MUST advance the active world pointer atomically to `(G + 1, R_next)` while recording `R_prev`, rollback MUST verify `R_prev`'s BLAKE3 integrity and restore it cleanly, and both operations MUST emit auditable receipts with non-empty `non_claims`.

#### Scenario: Non-monotonic generation, placeholder or mismatched BLAKE3 root, or missing rollback witness fails closed

r[kiln2.triad_native.wave20_aspen_world_witness_promotion.rejected]
- GIVEN a promotion or rollback request carrying a regressed or duplicate generation, a placeholder or corrupted BLAKE3 world-witness digest, or an unverified/missing target root
- WHEN `scripts/kiln2_world_promote.nu` validates the transition
- THEN it MUST reject the transition fail closed with an explicit witness-integrity or generation-fence error, exit non-zero, and leave the currently active world pointer unchanged.
