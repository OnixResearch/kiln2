## Context

`shadow-parity-and-chaoscontrol-qualification` depends on `live-mcp-and-fleet-cli-server`, `valence-ed25519-and-bao-attestation`, and `wire-live-forge-ingress-egress`, and is itself a hard prerequisite for `single-writer-production-cutover`. The legacy cutover plan in `OnixResearch/kiln` requires >= 72 hours of isolated `shadow/*` dual-read parity with zero external side effects and zero unexplained state drift across claims, host drains, merge-train gates, and Cockpit GUI DTOs. Meanwhile, `kiln2`'s Rising-Tide Mandate (`.cairn/specs/rising-tide/spec.md`) mandates strict non-substitutable provenance classes (`fresh_physical_host`, `deterministic_chaoscontrol_vm`, `hermetic_local_vm`, `cassette_replay`, `loopback_unit`), mandatory non-empty `non_claims`, zero forbidden shell-glue executables, and `min_distinct_physical_hosts >= 2`.

## Decisions

### Decision: Model Phase 2 qualification as a composite fail-closed receipt in `kiln-conformance`

**Choice:** Implement a deterministic `ShadowParityQualificationReport` and `DualTrackQualificationGate` inside `crates/kiln-conformance/src/qualification.rs` that aggregates `differential-execution-core` pairwise comparison verdicts across all five parity domains alongside two disjoint Rising-Tide `ValenceEvidenceEnvelope` (`valence.evidence-bundle.v1`) checks: one targeting `PromotionProfile::ChaosControlVm` (`deterministic_chaoscontrol_vm`) and one targeting `PromotionProfile::FleetMultiHost` (`fresh_physical_host`, `min_distinct_physical_hosts >= 2`).

**Rationale:** Keeping qualification verification inside `kiln-conformance` avoids adding a ninth workspace crate (respecting `MAX_WORKSPACE_CRATES = 8`), preserves `kiln-domain` and `kiln-aspen-actors` `#![no_std]` purity, and allows `single-writer-production-cutover` to verify the exact BLAKE3 qualification receipt digest without re-implementing Rising-Tide rules.

### Decision: Require both `chaoscontrol-explore` VM fault injection and `>= 2` fresh physical hosts without cross-substitution

**Choice:** Gate cutover qualification on *both* independent provenance tracks passing simultaneously: `chaoscontrol-explore` deterministic VM fault-injection runs (verifying linearizable claim exclusivity, monotonic fencing tokens, and fail-closed `Uncertain` drain halts across injected partitions, leader kills, and clock skew with deterministic seeds) AND independent `fresh_physical_host` observations from at least two distinct physical hosts (`physical_host_id` and `routable_address` validated via `host-control-core` selectors and `artifact-binding-core`). Any attempt to satisfy either track with `cassette_replay`, `loopback_unit`, `hermetic_local_vm`, or the other track fails closed with `E_RTM_PROVENANCE_SUBSTITUTION`, `E_RTM_CASSETTE_REPLAY_NOT_FRESH`, or `E_RTM_LOOPBACK_UNIT_NOT_FRESH`.

**Rationale:** Deterministic VM exploration finds deep interleaving and consensus-fault bugs that physical clusters rarely hit on demand, while `>= 2` distinct physical hosts validate real LAN/iroh networking, hardware/OS behavior, and `host-control-core` topology bindings. Neither class implies the other.

### Decision: Enforce anti-theater negative-DENY tests for every parity domain and shadow write boundary

**Choice:** Pair every positive parity and qualification scenario in `crates/kiln-conformance/tests/` with explicit fault-injection negative-DENY tests (seventh claim admitted, ignored `Uncertain` drain halt, unapproved Lean axiom or Ban-5 omission, drifted Cockpit DTO field, non-zero external write in `shadow/*`, duplicate physical host address, missing `non_claims`, or `bash`/`python3` executable).

**Rationale:** Guarantees that the qualification harness actually detects regressions and cannot pass vacuously (Ban 5 anti-theater compliance).

## Risks / Trade-offs

- **Shipped production LOC ceiling**: `kiln-conformance` is a dev/conformance harness crate, and any helper types shared with production must not push shipped production LOC over `MAX_PROD_RUST_LOC = 12_000`. Mitigation: keep all qualification harnesses and fixtures inside `crates/kiln-conformance` and verify `count_workspace_production_loc` in `repo_invariants`.
- **Non-determinism in `chaoscontrol-explore` scenarios**: Unseeded fault injection could cause flaky qualification runs. Mitigation: require explicit seed recording, replayable fault schedules, and bounded step counts in every `deterministic_chaoscontrol_vm` stage observation.
- **Shadow write leakage**: Misconfigured shadow adapters could emit live GitHub/Radicle/claim mutations during the 72-hour soak. Mitigation: assert `external_write_count == 0` and namespace prefix `shadow/` as a mandatory admission predicate in the Phase 2 receipt.
