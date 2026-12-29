## ADDED Requirements

### Requirement: Live two-host Aspen Multi-Raft fabric, `aspen-vault`, and 72-hour Mantle-native shadow soak

r[kiln2.rising_tide.live_aspen_fabric_two_host_soak] Live Phase 2 shadow qualification MUST operate healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and read-only `kiln2-shadow.service` instances across `>= 2` distinct physical hosts (`britton-desktop` and `aspen3`, zero Nix, deployed strictly from Mantle-native static `x86_64-unknown-linux-musl` binaries under `/mantle/store` with `nix_store_elf_refs_remaining == 0` and zero local SQLite), binding both hosts' `kiln2-shadow.service` instances to the replicated Aspen Multi-Raft shadow dataspace (`shadow-onix-prod`) and live `aspen-vault`. The continuous shadow-parity soak MUST run for `>= 72` hours with `external_write_count == 0`, `NRestarts == 0` on both hosts, verifiable `fresh_physical_host >= 2` Rising-Tide receipts, mandatory non-empty `non_claims`, `mneme check docs/architecture.mneme --strict --json` passing, and all `kiln2` Day-0 ceilings preserved (`<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores `ignore = []`, zero Python/POSIX).

#### Scenario: Continuous 72-hour two-host Mantle-native Aspen soak with zero restarts and zero external writes passes Track B

r[kiln2.rising_tide.live_aspen_fabric_two_host_soak.accepted]
- GIVEN healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and read-only `kiln2-shadow.service` running on both `britton-desktop` and `aspen3` from `/mantle/store` static musl binaries (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite) bound to replicated `shadow-onix-prod`, with `min_elapsed_soak_hours >= 72`, `NRestarts == 0`, `external_write_count == 0`, non-empty `non_claims`, and passing `mneme check docs/architecture.mneme --strict --json`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` and `kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh-physical-host` execute
- THEN both gates MUST emit deterministic BLAKE3 receipts confirming `soak_complete = true`, `promoted = true`, `fresh_physical_host >= 2`, and exit `0`.

#### Scenario: Incomplete soak, service restart, shadow write, single-host collapse, or Nix/SQLite artifact fails closed

r[kiln2.rising_tide.live_aspen_fabric_two_host_soak.rejected]
- GIVEN a shadow soak receipt or live host probe reporting `min_elapsed_soak_hours < 72`, `NRestarts > 0`, `external_write_count > 0`, fewer than 2 distinct physical hosts or duplicate routable addresses, a non-`/mantle/store` or Nix-linked binary, an unreachable `molten.service` / `molten-fabric.service` / `aspen-vault.service`, local SQLite usage, empty `non_claims`, or `cassette_replay` / VM provenance substitution
- WHEN `checks/shadow-convergence/verify.nu --strict --json` or `kiln2 rising-tide-check` evaluates the evidence
- THEN admission MUST fail closed with explicit violation diagnostics and non-zero exit without marking `soak_complete = true`.

### Requirement: Five-domain live parity convergence and dual-track Phase 2 qualification digest

r[kiln2.rising_tide.five_domain_live_parity_convergence] Live Phase 2 convergence MUST resolve the real divergences recorded in `evidence/phase2-live-five-domain-parity.json`—specifically `host_drains` reporting `1/4` draining (`["britton-desktop"]`) on `aspen3` vs `0` in `kiln2-shadow`, and `cairn_lifecycle` aggregating `431` changes across `14` repositories on `britton-desktop` vs `0` in `kiln2-shadow`—by ingesting live read-only Aspen/fleet projections across all five domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`) without masking mismatches until `5/5` domains achieve `match` on both physical hosts over the continuous `>= 72`-hour soak. The converged five-domain parity receipt MUST be paired with non-substitutable Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`) fault-injection evidence and mandatory non-empty `non_claims` to emit a deterministic BLAKE3 Phase 2 qualification digest admitted by `kiln2 cutover-gate`, while maintaining `<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), zero local SQLite, zero Nix, and zero Python/POSIX.

#### Scenario: Unmasked 5/5 domain convergence paired with Track A `chaoscontrol-explore` emits an admitted Phase 2 qualification digest

r[kiln2.rising_tide.five_domain_live_parity_convergence.accepted]
- GIVEN `evidence/phase2-live-five-domain-parity.json` and `evidence/phase2-two-host-shadow-soak-final.json` recording `match` across all five live domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, `cairn_lifecycle`) on both `britton-desktop` and `aspen3` over `>= 72` hours with `external_write_count == 0`, exact 17-type `COCKPIT_DTO_SCHEMA_BLAKE3` parity, passing Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`) evidence, and non-empty `non_claims`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` emits `evidence/phase2-dual-track-qualification.json` and its BLAKE3 qualification digest is supplied to `kiln2 cutover-gate`
- THEN `five_domain_all_match` MUST be `true`, `verify.nu` MUST exit `0`, and `kiln2 cutover-gate` MUST admit the Phase 2 qualification digest with zero parity or provenance violations.

#### Scenario: Any unresolved domain divergence, masked mismatch, or missing Track A `chaoscontrol-explore` evidence fails closed

r[kiln2.rising_tide.five_domain_live_parity_convergence.rejected]
- GIVEN a live parity snapshot where any of the five domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, or `cairn_lifecycle`) remains `diverged` (such as `host_drains` `1/4` vs `0` on `aspen3` or `cairn_lifecycle` `431` changes across `14` repos vs `0` on `britton-desktop`), omits a domain, breaks `COCKPIT_DTO_SCHEMA_BLAKE3` parity, omits or substitutes Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`) evidence, or omits `non_claims`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` or `kiln2 cutover-gate` evaluates the qualification bundle
- THEN admission MUST fail closed (`five_domain_all_match = false` / `admitted = false`) with explicit divergence or provenance diagnostics and exit non-zero without emitting an admitted Phase 2 qualification digest.
