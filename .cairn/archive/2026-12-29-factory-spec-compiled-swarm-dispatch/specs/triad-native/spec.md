## ADDED Requirements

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
