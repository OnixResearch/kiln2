## Context

`aspen-world-prolly-and-playback-spine` is a Wave 7 architectural spine change depending on `aspen-no-std-retention-coordination-vault` and `aspen-fastpath-and-service-fsm-actors`. In Aspen, the World & Prolly subsystem (`molten-world-head`, `molten-world-ops`, `molten-world-commit-merge`, `molten-world-promotion`, `molten-world-witness`, `molten-prolly-map`) provides content-addressed branch heads, commit-merge DAGs, witness-attested branch promotions, and capability-rooted Prolly Merkle maps for O(log N) state diffing, while `molten-world-replay` and `molten-playback` provide sealed deterministic replay fixtures, effect-log validation, freshness checks, and divergence localization.

At the same time, `kiln2` enforces non-negotiable Day-0 boundaries:
- `crates/kiln-projections` is one of the 4 pure-core crates (`cargo-octet guard --pure-core`: zero filesystem, zero network, zero Redb/SQLite, zero ambient clocks, `#![forbid(unsafe_code)]`).
- `Cargo.toml` is capped at `<= 8` crates, shipped production Rust is capped at `<= 12_000` LOC, and `deny.toml` enforces `ignore = []`, `yanked = "deny"`, and `0` CVEs.
- Inspecting Aspen's `std` World/Prolly/Playback shell crates shows they depend on `redb`, `iroh`, and `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`). Linking those `std` shell crates directly into `kiln-projections` or `kiln-conformance` would simultaneously violate `--pure-core` purity and fail `cargo deny check advisories`.

## Decisions

### Decision: Consume Aspen World & Prolly semantics through pure-core canonical records and wire-protocol ports in `kiln-projections`

**Choice:** Implement a compact, pure-core `world_prolly` module in `crates/kiln-projections/src/world_prolly.rs` defining canonical Preserves-compatible records (`WorldBranchHeadProjection`, `WorldCommitMergeLink`, `WorldWitnessPromotionReceipt`, `ProllyStateRoot`, `ProllyMerkleDiffProof`, `OuroborosWorldChannelView`) and deterministic port traits matching the wire schemas of `molten-world-head`, `molten-world-ops`, `molten-world-commit-merge`, `molten-world-promotion`, `molten-world-witness`, and `molten-prolly-map`. Project Ouroboros self-build channels (`ouroboros/cairn-*`), merge-train speculative batches, and incremental `CockpitStreamFrame` deltas over Prolly chunk-boundary roots so unchanged subtrees short-circuit in O(log N) work via deterministic BLAKE3 early-cutoff digests.

**Rationale:** Pure-core canonical records and port adapters keep `kiln-projections` 100% I/O-free (`cargo-octet guard --pure-core` clean), avoid pulling `redb`, `iroh`, or `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`) into `Cargo.lock`, add zero new workspace crates (`<= 8`), and remain wire-compatible with live `molten` World/Prolly services wired at the Wave 8 runtime edge (`aspen-live-raft-runtime-and-vault-edge`).

### Decision: Require witness-backed World promotion receipts with strict branch isolation and mandatory `non_claims`

**Choice:** Gate every projected World branch promotion from `ouroboros/cairn-*` or a speculative merge-train batch on: (1) valid channel prefix isolation (`ouroboros/cairn-*` or `merge-train/*`, never unattested direct `main` overwrite), (2) monotonic generation and parent-commit ancestry matching the prior `WorldBranchHeadProjection`, (3) an out-of-band pinned witness attestation (`WorldWitnessPromotionReceipt`) carrying a distinct witness identity and valid 64-hex BLAKE3 state root (never trusting unsigned or self-witnessed payload claims), and (4) non-empty explicit `non_claims` disclaiming network consensus finality or live host execution.

**Rationale:** Mirrors Aspen's `molten-world-witness` and `molten-world-promotion` fail-closed authority separation and `kiln2`'s Ban 2 anti-theater and Ouroboros Constitutional Brake laws, ensuring a compromised projection or speculative batch cannot forge branch promotion.

### Decision: Integrate Aspen deterministic replay and playback into `kiln-conformance` as a sealed shadow-parity verifier that never substitutes for live Rising-Tide tracks

**Choice:** Implement `crates/kiln-conformance/src/world_playback.rs` modeling Aspen's `molten-world-replay` and `molten-playback` contracts (`WorldReplayJournal`, `PlaybackEffectEntry`, `ReplayFreshnessWindow`, `FiveDomainReplayReport`, `ReplayDivergenceDiagnostic`) over pure canonical envelopes. Replay captured Multi-Raft & shadow journals deterministically across all five parity domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`), verifying sequence monotonicity, sealed observation boundaries (zero live network/clock reads during replay), effect-log digest chaining, and exact state-root equivalence against `differential-execution-core`. Tag every emitted replay verdict explicitly with `EvidenceProvenanceClass::CassetteReplay` and enforce via `RisingTidePromotionGate` that playback receipts NEVER satisfy `fresh_physical_host` or `deterministic_chaoscontrol_vm`.

**Rationale:** Deterministic journal playback catches subtle ordering, retention, and projection regressions across all five domains in seconds with reproducible divergence localization, while strict Rising-Tide provenance tagging prevents replay theater from eroding real physical-host (`>= 2` hosts) or `chaoscontrol-explore` qualification.

## Risks / Trade-offs

- **Transitive CVE or `std` shell leakage into `Cargo.lock`**: Directly adding `molten-world-promotion`, `molten-world-witness`, or `molten-world-head` as Cargo dependencies would introduce `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`) and `redb`/`iroh`. Mitigation: use pure-core canonical record adapters and Preserves wire-protocol ports only, verified continuously by `cargo deny check advisories` (`ignore = []`), `cargo octet guard --pure-core`, and `repo_invariants`.
- **Shipped production LOC pressure**: Adding rich World/Prolly and replay structures could push shipped production Rust toward the `12_000` LOC ceiling. Mitigation: keep `world_prolly.rs` compact and reuse `kiln_projections::hash_domain` / `kiln_domain::Blake3Hex64`, place heavy scenario fixtures in `crates/kiln-conformance/tests/world_prolly_and_playback.rs`, and verify `production_rust_loc_within_ceiling` in `repo_invariants`.
- **Schema drift with Cockpit GUI DTOs**: Extending `CockpitStreamFrame` or `views.rs` without updating schema contracts could trigger `vein --check-schema-drift`. Mitigation: keep new Prolly/World projection views additive behind dedicated canonical structs in `world_prolly.rs` and run `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` in verification.
