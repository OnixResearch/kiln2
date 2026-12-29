## ADDED Requirements

### Requirement: Automated dual-track Lattice HIL canary and ChaosControl promotion stage

r[kiln2.rising_tide.automated_hil_canary_and_chaoscontrol_stage] Every production-bound Cairn candidate in `OnixResearch/kiln2` MUST be promoted through automated Lattice durable pipeline stages declared under `deploy/` and validated by `contracts/ouroboros-contracts.ncl` (`NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry`, `NonEmptyStringArray`) that execute BOTH strictly non-substitutable verification tracks:
- **Track A (`deterministic_chaoscontrol_vm`)**: live KVM `chaoscontrol-explore` deterministic fault injection binding real candidate-identity kernel and initrd BLAKE3 digests (`Blake3Hex64::parse_non_placeholder_wire`) to a clean `chaoscontrol.run-summary.v1` campaign (`bugs_found == 0`, `distinct_failing_assertions == 0`, `liveness_gaps_count == 0`, `assertion_catalog_status == "accepted"`).
- **Track B (`fresh_physical_host >= 2`)**: Mantle-native static `x86_64-unknown-linux-musl` canary rollout via `onix deploy` strictly from `/mantle/store` (`nix_invocations == 0`, zero local SQLite, zero Python/POSIX) onto `>= 2` distinct physical hosts verified by live `scripts/shadow_soak_probe.nu` 5-domain differential parity (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle` all `match`, `NRestarts == 0`, `external_write_count == 0`).

The pipeline MUST forbid mock, loopback, or `cassette_replay` substitution for either track, MUST trigger immediate Merkle generation rollback (`onix activate --rollback`) on any canary activation fault, restart, write-isolation breach, or 5-domain parity divergence, and MUST uphold all `kiln2` invariants (`<= 8` crates, `<= 12_000` shipped prod LOC, `--pure-core` on `kiln-projections`, `deny.toml` `ignore = []` + `[bans]` `ed25519-dalek:<3.0.0` and `curve25519-dalek:<5.0.0`, `0` CVEs, `0` Octet/Vein/schema drift findings, and mandatory non-empty `non_claims`).

#### Scenario: Production-bound Cairn passing live KVM ChaosControl and two-host Mantle canary parity is promoted cleanly

r[kiln2.rising_tide.automated_hil_canary_and_chaoscontrol_stage.accepted]
- GIVEN a production-bound Cairn candidate validated by `contracts/ouroboros-contracts.ncl` whose Track A live KVM `chaoscontrol-explore` run succeeds cleanly with real candidate-identity kernel and initrd BLAKE3 digests (`bugs_found == 0`, `distinct_failing_assertions == 0`, `liveness_gaps_count == 0`), AND whose Track B Mantle static-musl canary deployed via `onix deploy` from `/mantle/store` onto `>= 2` distinct physical hosts (`nix_invocations == 0`) passes live `scripts/shadow_soak_probe.nu` `5/5` domain parity with `NRestarts == 0`, `external_write_count == 0`, verified `onix activate --rollback` generation retention, and non-empty `non_claims`
- WHEN the Lattice HIL promotion stage evaluates both Track A and Track B verdicts via `kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh_physical_host`
- THEN the stage MUST admit promotion (`promoted = true`), retain the rollback Merkle generation pointer, and exit `0` with zero provenance or invariant violations.

#### Scenario: Mock/cassette substitution, single-host collapse, or 5-domain parity divergence fails closed and triggers Merkle rollback

r[kiln2.rising_tide.automated_hil_canary_and_chaoscontrol_stage.rejected]
- GIVEN a Cairn candidate whose Track A run substitutes mock/loopback/`cassette_replay` fixtures or fails any ChaosControl invariant, OR whose Track B canary targets `< 2` distinct physical hosts, invokes Nix or a non-`/mantle/store` binary, records `NRestarts > 0` or `external_write_count > 0`, or exhibits any diverged domain (`< 5/5`) in `scripts/shadow_soak_probe.nu`
- WHEN the Lattice HIL promotion stage evaluates the candidate
- THEN promotion MUST fail closed (`promoted = false`, non-zero exit), invoke `onix activate --rollback` to restore the prior verified Merkle generation on affected canary hosts, and record explicit violation diagnostics without advancing the Cairn wave.

### Requirement: Zero-theater BLAKE3 HIL receipt chain and live `kiln2 cutover-gate` verification

r[kiln2.rising_tide.zero_theater_hil_receipt_chain] Every automated HIL canary rollout and `chaoscontrol-explore` campaign MUST be cryptographically bound into an immutable receipt bundle under `evidence/` (`evidence/factory-hil-canary-receipt.json` and `evidence/factory-rising-tide-chain.json`) whose digests all satisfy `Blake3Hex64::parse_non_placeholder_wire` (forbidding synthetic 16-char repeated-hex placeholder digests and malformed wire prefixes). Every receipt bundle MUST include mandatory non-empty `non_claims`, `nix_invocations == 0`, zero hardcoded user or host path prefixes, explicit Track A candidate-identity and run-summary digests, explicit Track B `/mantle/store` binary digest, distinct physical host observations, 5-domain `scripts/shadow_soak_probe.nu` parity receipt digest, and Merkle rollback verification state, and MUST pass live fail-closed verification through `kiln2 cutover-gate`, `mneme check docs/architecture.mneme --strict --json`, `cargo deny check advisories`, `cargo deny check bans`, and `nu scripts/vein_octet_precommit.nu all`.

#### Scenario: Non-placeholder BLAKE3 HIL receipt bundle passes live `kiln2 cutover-gate` admission

r[kiln2.rising_tide.zero_theater_hil_receipt_chain.accepted]
- GIVEN `evidence/factory-hil-canary-receipt.json` and `evidence/factory-rising-tide-chain.json` binding real `Blake3Hex64::parse_non_placeholder_wire`-valid Track A ChaosControl candidate-identity/run-summary digests and Track B `/mantle/store` multi-host 5-domain parity and rollback digests, with mandatory non-empty `non_claims`, `nix_invocations == 0`, zero hardcoded host paths, and passing `deny.toml` (`ignore = []`) and Octet/Vein/Mneme checks
- WHEN `kiln2 cutover-gate` verifies the receipt bundle live
- THEN admission MUST succeed (`admitted = true`, exit `0`) emitting a deterministic aggregate BLAKE3 receipt digest with zero schema, provenance, or hygiene findings.

#### Scenario: Placeholder digest, hardcoded host path, Nix invocation, or empty `non_claims` fails `kiln2 cutover-gate` closed

r[kiln2.rising_tide.zero_theater_hil_receipt_chain.rejected]
- GIVEN an HIL receipt bundle containing any synthetic repeated-hex placeholder digest rejected by `Blake3Hex64::parse_non_placeholder_wire`, any hardcoded user/host path prefix, `nix_invocations > 0`, missing Track A or Track B linkage, empty `non_claims`, or stale unverified digests
- WHEN `kiln2 cutover-gate` or `contracts/ouroboros-contracts.ncl` evaluates the receipt bundle
- THEN verification MUST fail closed (`admitted = false`, non-zero exit) citing the exact digest, path, provenance, or `non_claims` violation without admitting cutover or promotion.
