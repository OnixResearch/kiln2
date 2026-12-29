## Context

`aspen-live-cluster-shadow-convergence` is the final Wave 8 live-cluster qualification change (preserving its directory slug so Wave 10's `depends_on` graph remains valid), depending directly on `aspen-live-raft-runtime-and-vault-edge`. Earlier waves already verified Track A `chaoscontrol-explore` deterministic `/dev/kvm` multi-VM fault injection (`evidence/staging-drill-and-chaoscontrol-receipt.json`, `bugs_found == 0`, `exit_code == 0`) and Mantle-native static musl `/mantle/store` deployment of `kiln2`.

In production, legacy `OnixResearch/kiln` (`kiln-fleet`) is broken and leaderless (`503 fleet_cluster_not_leader`, `has_quorum=false`, `/v1/snapshot` timing out). Continuing to require a 72-hour differential shadow-parity soak against a leaderless daemon—or a 7-day post-cutover rollback soak keeping legacy `kiln` hot—provides zero engineering safety and stalls cutover behind a dead service. Wave 8 therefore replaces legacy differential soak ceremony with **direct greenfield Aspen-native dual-track live cluster qualification & cutover**.

## Decisions

### Decision: Operate live Mantle-native `molten` + `molten-fabric` + `aspen-vault` + `kiln2` across `>= 2` physical hosts for Track B greenfield qualification

**Choice:** Deploy and verify healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` across at least two distinct physical hosts (`britton-desktop` at `100.110.43.11` and `aspen3` at `100.108.13.4`) strictly from Mantle-native static `x86_64-unknown-linux-musl` binaries under `/mantle/store` (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, `NRestarts == 0`). Bind both hosts' `kiln2` instances to the replicated Aspen Multi-Raft dataspace and live `aspen-vault.service`, and audit host provenance, service health, zero Nix/SQLite invariants, and cross-host Multi-Raft quorum directly via `checks/shadow-convergence/verify.nu`.

**Rationale:** Testing live `kiln2` directly on physical Aspen Multi-Raft + Iroh QUIC fabric + `aspen-vault` validates real cross-host consensus, Redb durability, vault secret authority, and Mantle-native static musl packaging under physical clocks and networks without depending on broken legacy `kiln-fleet` availability or wasting 72 hours polling a `503 fleet_cluster_not_leader` endpoint.

### Decision: Prove live cross-host Multi-Raft consensus & replication across all five `kiln2` native domains

**Choice:** Execute live end-to-end functional verification across `britton-desktop` and `aspen3` over replicated Aspen Multi-Raft consensus and record deterministic receipts in `evidence/phase2-greenfield-five-domain-functional.json` covering all five `kiln2` native domains:
1. `claims`: live acquire, touch, renew, transfer, and release lifecycle across both physical hosts plus fail-closed overlap rejection (`409`/conflict denial on overlapping scopes).
2. `host_drains`: live drain FSM state transitions replicated across hosts plus fail-closed `Uncertain` halt behavior when quorum/drain safety invariants are threatened.
3. `merge_train`: live proof-carrying merge-train admission verifying Vein/evidence digest binding and fail-closed rejection of unverified candidates.
4. `cockpit_gui_dtos`: exact 17-type Kamacite `COCKPIT_DTO_SCHEMA_BLAKE3` (`f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0`) pinning and strictly monotonic `CockpitStreamCursor` / `CockpitStreamFrame` replication across both hosts.
5. `cairn_lifecycle`: live Cairn DAG ingestion and validation across hosts with deterministic projection visibility.

`checks/shadow-convergence/verify.nu` MUST fail closed (`five_domain_functional_pass = false`, non-zero exit) if any domain fails functional checks, fails cross-host replication verification, omits a domain, or exhibits `NRestarts > 0`.

**Rationale:** Direct functional end-to-end proof across all five native domains exercises real read/write Multi-Raft state transitions, fail-closed safety invariants, and cross-host replication directly—providing strictly stronger assurance than passive parity against a leaderless legacy daemon.

### Decision: Emit a non-substitutable dual-track BLAKE3 Phase 2 qualification digest feeding direct greenfield `kiln2 cutover-gate`

**Choice:** Produce `evidence/phase2-dual-track-qualification.json` binding:
- **Track A (`deterministic_chaoscontrol_vm`):** Verified live `/dev/kvm` `chaoscontrol-explore` multi-VM deterministic fault-injection run summary digest (`bugs_found == 0`, `exit_code == 0`, sourced from `evidence/staging-drill-and-chaoscontrol-receipt.json` or a fresh `/dev/kvm` campaign run).
- **Track B (`fresh_physical_host >= 2`):** Verified live two-host physical Aspen Multi-Raft + `aspen-vault` functional qualification receipt (`evidence/phase2-greenfield-five-domain-functional.json`) proving `5/5` native domains pass across `britton-desktop` and `aspen3` with `nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, and `NRestarts == 0`.
- Strict `mneme check docs/architecture.mneme --strict --json` pass (`consistent: true`, `0` diagnostics) and mandatory non-empty `non_claims`.

Validate both accepted admission and fail-closed negative-DENY rejections (single-host collapse or duplicate routable addresses, `NRestarts > 0`, unreachable `molten`/`molten-fabric`/`aspen-vault`, Nix/non-`/mantle/store` or local SQLite artifacts, any failing or omitted domain among the 5 domains, `COCKPIT_DTO_SCHEMA_BLAKE3` or stream monotonicity violation, failing/missing Track A `chaoscontrol-explore` evidence with `bugs_found > 0` or `exit_code != 0`, provenance substitution such as `cassette_replay`, or empty `non_claims`) via `checks/shadow-convergence/test.nu`, then pass the resulting BLAKE3 qualification digest to `kiln2 cutover-gate` for direct greenfield activation and immediate legacy `kiln` archival.

**Rationale:** Preserves every genuine Rising-Tide safety property—non-substitutable Track A deterministic fault injection plus Track B physical multi-host consensus verification, Merkle generation rollback via `onix activate --rollback`, and explicit `non_claims`—while eliminating dead-daemon soak theater.

## Risks / Trade-offs

- **No legacy `kiln-fleet` hot-rollback target after greenfield cutover**: Because legacy `kiln-fleet` is already broken and leaderless (`has_quorum=false`, `503 fleet_cluster_not_leader`), reverting to legacy `kiln-fleet` is not a viable recovery path. Mitigation: enforce host-level atomic Merkle generation rollback via `onix activate --rollback` (`--prev-gen-rollback-enabled`), roll out one host at a time via single-trunk `onix deploy <host>` from `onix-core` `main` with post-activation smoke checks, and export a signed 16 KiB Bao immutable archive bundle of legacy `OnixResearch/kiln` before decommissioning.
- **Transient service restart or incomplete cross-host replication during functional verification**: A crashed unit or un-replicated write would invalidate Track B consensus proof. Mitigation: `checks/shadow-convergence/verify.nu` verifies systemd `NRestarts == 0` across `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` on both hosts and confirms cross-host state visibility on the peer host before emitting an admitted digest.
- **Accidental Nix or POSIX/Python regression in verification scripts**: Quick operational checks can accidentally introduce legacy shell wrappers or `/nix/store` links. Mitigation: author `checks/shadow-convergence/{verify,test}.nu` strictly in pure Nushell invoking direct `kiln2`, `mantle`, `mneme`, and `cairn` binaries, verified by `nu scripts/vein_octet_precommit.nu all` and `kiln-conformance::repo_invariants`.
