## Context

Wave 10 (`factory-rising-tide-hil-and-chaoscontrol-stage`) bridges Wave 8 (`aspen-live-cluster-shadow-convergence`) and Wave 9 (`factory-spec-and-tcb-review-inversion`) into the continuous autonomous software factory. Existing evidence artifacts (`evidence/staging-drill-and-chaoscontrol-receipt.json`, `evidence/phase2-live-five-domain-parity.json`, and `evidence/lattice-ouroboros-bootstrap-run.json`) established individual building blocks: live KVM `chaoscontrol-explore` campaigns with `chaoscontrol.candidate_identity.v1` and `chaoscontrol.run-summary.v1` receipts, declarative Mantle zero-Nix manifests (`deploy/kiln2-shadow.ncl`), and Lattice durable orchestration (`deploy/ouroboros-orchestration.ncl`). Wave 10 unifies these stages into an automated, fail-closed dual-track promotion and receipt chain for every production-bound Cairn.

## Decisions

### Decision: Require automated dual-track Lattice promotion pairing Track A `chaoscontrol-explore` with Track B Mantle multi-host HIL canary

**Choice:** Author `deploy/factory-hil-pipeline.ncl` and `deploy/factory-hil-canary.ncl` conforming to `contracts/ouroboros-contracts.ncl` (`NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry` with `max_observed_failure_retries <= 2`, and `NonEmptyStringArray`). Every production-bound Cairn MUST pass two strictly non-substitutable stages before promotion:
1. **Track A (`deterministic_chaoscontrol_vm`)**: Execute live KVM `chaoscontrol-explore` fault-injection campaigns binding real `chaoscontrol.candidate_identity.v1` kernel and initrd BLAKE3 digests (`Blake3Hex64::parse_non_placeholder_wire`) to a clean `chaoscontrol.run-summary.v1` outcome (`bugs_found == 0`, `distinct_failing_assertions == 0`, `liveness_gaps_count == 0`, `assertion_catalog_status == "accepted"`).
2. **Track B (`fresh_physical_host >= 2`)**: Roll out Mantle-native static `x86_64-unknown-linux-musl` binaries exclusively from `/mantle/store` via `onix deploy` (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite) onto at least two distinct physical hosts (`britton-desktop` and `aspen3`), run live `scripts/shadow_soak_probe.nu` 5-domain differential parity (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`), and verify `5/5` unmasked `match`, `NRestarts == 0`, and `external_write_count == 0`.

Any failure in canary activation, host health, write isolation, or 5-domain parity MUST trigger immediate Merkle generation rollback via `onix activate --rollback` and record the rollback generation digest in the stage receipt.

**Rationale:** Pairing deterministic KVM schedule exploration with physical multi-host Mantle canary rollout eliminates both simulation-only blind spots and live-only flake theater while keeping rollback deterministic and O(1) via Merkle generation pointers.

### Decision: Bind every HIL canary and ChaosControl run into a zero-theater BLAKE3 receipt chain verified by `kiln2 cutover-gate`

**Choice:** Emit `evidence/factory-hil-canary-receipt.json` and `evidence/factory-rising-tide-chain.json` capturing the cryptographic hash chain from Cairn change digest -> Track A `candidate_identity_digest` and `run_summary_digest` -> Track B `/mantle/store` static-musl binary digest, distinct physical host endpoints, 5-domain `scripts/shadow_soak_probe.nu` receipt digest, rollback generation verification digest -> aggregate BLAKE3 chain digest. Every digest MUST satisfy `Blake3Hex64::parse_non_placeholder_wire` (rejecting any 16-char repeated-hex placeholder run), every receipt MUST carry mandatory non-empty `non_claims`, `nix_invocations == 0`, zero hardcoded user/host path prefixes, and zero Python/POSIX commands, and final promotion MUST pass live `kiln2 rising-tide-check` and `kiln2 cutover-gate` evaluation.

**Rationale:** Content-addressed receipt chaining makes it impossible to splice stale Track A runs onto new binaries, substitute `cassette_replay` or loopback fixtures for physical hosts, or slip placeholder digests past Nickel compile-time contracts and Rust runtime verification.

### Decision: Enforce all `kiln2` compile-time, supply-chain, and hygiene invariants as non-negotiable stage gates

**Choice:** Gate every Wave 10 pipeline definition and receipt artifact on the full `kiln2` Day-0 invariant set: `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `--pure-core` on `kiln-projections`, `contracts/ouroboros-contracts.ncl` evaluation, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0` and `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein/schema drift findings (`nu scripts/vein_octet_precommit.nu all`), `mneme check docs/architecture.mneme --strict --json`, and zero Nix (`mantle` only).

**Rationale:** Factory automation must never trade away `kiln2`'s foundational compile-time, cryptographic, or footprint ceilings to accelerate promotion throughput.

## Risks / Trade-offs

- **KVM or secondary physical host unavailability during an autonomous factory wave**: If `/dev/kvm` is unavailable or `aspen3` is offline/draining, Track A or Track B cannot complete honestly. Mitigation: fail closed with an explicit blocked receipt (never fall back to `cassette_replay`, loopback stubs, or single-host duplication) and trigger bounded `CircuitBreakerRetry` (`max_observed_failure_retries <= 2`) before escalating to the operator approval surface.
- **Partial canary rollout leaving skewed generations across physical hosts**: If host 1 activates a new `/mantle/store` generation and host 2 fails parity or health checks, split generations could persist. Mitigation: execute `onix activate --rollback` across every canary host on any non-zero probe or health error and verify post-rollback generation equality in `evidence/factory-hil-canary-receipt.json`.
- **Receipt drift or accidental host-path leakage in automated evidence JSON**: Automated collectors can inadvertently serialize user directories or placeholder digests during error handling. Mitigation: enforce `contracts/ouroboros-contracts.ncl` at Nickel evaluation time, `Blake3Hex64::parse_non_placeholder_wire` in `kiln2 cutover-gate`, and strict pre-commit hygiene checks rejecting host path prefixes and repeated-hex patterns.
