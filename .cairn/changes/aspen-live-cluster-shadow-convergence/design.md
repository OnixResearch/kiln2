## Context

`aspen-live-cluster-shadow-convergence` is the final Wave 8 qualification change, depending directly on `aspen-live-raft-runtime-and-vault-edge`. While earlier waves proved single-host staging rollback drills, Track A `chaoscontrol-explore` deterministic KVM exploration (`evidence/staging-drill-and-chaoscontrol-receipt.json`), and Mantle-native static musl rollout of `kiln2-shadow.service` at T+0h (`evidence/phase2-two-host-shadow-soak-start.json`), the first live five-domain differential probe (`evidence/phase2-live-five-domain-parity.json`) proved that real production state cannot be waved away by empty-baseline agreement: `aspen3` had `1/4` machines draining (`britton-desktop`) in `host_drains`, `britton-desktop` had `431` tracked changes across `14` repos in `cairn_lifecycle`, and elapsed soak was only `0.1899h` min / `0.1958h` max against the `72`-hour requirement.

## Decisions

### Decision: Operate live Mantle-native `molten` + `molten-fabric` + `aspen-vault` across `>= 2` physical hosts for a continuous 72-hour read-only shadow soak

**Choice:** Deploy and run `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and read-only `kiln2-shadow.service` across at least two distinct physical hosts (`britton-desktop` at `100.110.43.11` and `aspen3` at `100.108.13.4`) strictly from Mantle-native static `x86_64-unknown-linux-musl` binaries under `/mantle/store` (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite). Bind both hosts' `kiln2-shadow.service` instances to the replicated Aspen Multi-Raft shadow dataspace (`shadow-onix-prod`) and live `aspen-vault.service`, and verify continuously via `checks/shadow-convergence/verify.nu` that `external_write_count == 0`, `NRestarts == 0` across all shadow units on both hosts, and `min_elapsed_soak_hours >= 72`.

**Rationale:** Running both hosts against live replicated Aspen Multi-Raft + Iroh QUIC fabric validates real cross-host state replication, Redb durability, and vault connectivity under physical clocks and networks without ever attaching production write credentials or mutating legacy `kiln-fleet` state.

### Decision: Converge all five live domains (`5/5 match`) without masking divergences

**Choice:** Eliminate the two real divergences caught in `evidence/phase2-live-five-domain-parity.json` by ingesting live read-only Aspen/fleet projections into `shadow-onix-prod` across all five domains:
1. `claims`: live active claim set parity (beyond empty-set baseline).
2. `host_drains`: live fleet machine/drain state projection resolving the `aspen3` `1/4` draining (`["britton-desktop"]`) vs `0` divergence.
3. `merge_train`: live merge-train queue, pause state, and verdict projection.
4. `cockpit_gui_dtos`: exact 17-type `COCKPIT_DTO_SCHEMA_BLAKE3` (`f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0`) and cross-host bit-for-bit BLAKE3 parity.
5. `cairn_lifecycle`: live multi-repository Cairn projection resolving the `britton-desktop` `431` changes across `14` repositories vs `0` divergence.

`checks/shadow-convergence/verify.nu` MUST preserve any residual divergence unmasked and fail closed (`five_domain_all_match = false`, non-zero exit) unless all `5/5` domains report `match` across both physical hosts for the full `>= 72`-hour window.

**Rationale:** Masking or skipping diverged domains would defeat differential parity. Requiring unmasked `5/5` convergence ensures `kiln2-shadow` faithfully mirrors real multi-host fleet and multi-repo Cairn state before Phase 3 single-writer cutover.

### Decision: Emit a dual-track BLAKE3 Phase 2 qualification digest feeding `kiln2 cutover-gate`

**Choice:** Produce `evidence/phase2-dual-track-qualification.json` binding:
- Track A (`deterministic_chaoscontrol_vm`): verified `chaoscontrol-explore` KVM fault-injection run summary digest from `evidence/staging-drill-and-chaoscontrol-receipt.json`.
- Track B (`fresh_physical_host >= 2`): converged `>= 72`-hour two-host physical shadow-soak receipt (`evidence/phase2-two-host-shadow-soak-final.json` and `evidence/phase2-live-five-domain-parity.json`) with `5/5` domains `match`, `external_write_count == 0`, and `NRestarts == 0`.
- Strict `mneme check docs/architecture.mneme --strict --json` pass and mandatory non-empty `non_claims`.

Validate both positive admission and negative-DENY rejections (incomplete soak `< 72h`, `NRestarts > 0`, `external_write_count > 0`, any diverged domain `< 5/5`, provenance substitution, single-host duplication, or empty `non_claims`) via `checks/shadow-convergence/test.nu`, then pass the resulting BLAKE3 qualification digest to `kiln2 cutover-gate`.

**Rationale:** Keeps Track A deterministic simulation and Track B physical multi-host soak strictly non-substitutable while providing an immutable, machine-checkable Phase 2 qualification input to Phase 3 cutover.

## Risks / Trade-offs

- **Service restart or transient network flap mid-soak**: Any `NRestarts > 0` or undetected partition gap invalidates continuous 72-hour soak continuity. Mitigation: `checks/shadow-convergence/verify.nu` inspects live systemd `NRestarts` and monotonic `ActiveEnterTimestampMonotonic` on both hosts and resets/fails closed whenever `NRestarts > 0` or `min_elapsed_soak_hours < 72`.
- **Legacy `kiln-fleet` Raft quorum instability (`has_quorum = false`)**: Both hosts in the baseline probe reported legacy `cluster_has_quorum = false`. Mitigation: record legacy quorum state honestly in `evidence/phase2-live-five-domain-parity.json` and `non_claims`, never mutate legacy state (`external_write_count == 0`), and verify `molten.service` maintains clean Multi-Raft quorum independently.
- **Accidental scope bleed or Nix/POSIX regression in check scripts**: Quick ops scripts can accidentally introduce `bash`/`python3` or `/nix/store` references. Mitigation: author `checks/shadow-convergence/{verify,test}.nu` strictly in Nushell using direct `kiln2`, `mantle`, `mneme`, and `cairn` binaries, verified by `nu scripts/vein_octet_precommit.nu all` and `kiln-conformance::repo_invariants`.
