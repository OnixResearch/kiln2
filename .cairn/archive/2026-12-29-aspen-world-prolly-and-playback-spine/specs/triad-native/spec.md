## ADDED Requirements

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
