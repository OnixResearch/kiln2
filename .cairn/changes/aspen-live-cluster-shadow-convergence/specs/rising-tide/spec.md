## ADDED Requirements

### Requirement: Live two-host Mantle-native Aspen Multi-Raft, `aspen-vault`, and Track A/B dual-track greenfield qualification

r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification] Direct greenfield Phase 2 qualification MUST operate healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` instances across `>= 2` distinct physical hosts (`britton-desktop` and `aspen3`, zero Nix, deployed strictly from Mantle-native static `x86_64-unknown-linux-musl` binaries under `/mantle/store` with `nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, and `NRestarts == 0`), bound to live replicated Aspen Multi-Raft consensus and `aspen-vault`. Qualification MUST drop any dependency on broken/leaderless legacy `kiln-fleet` differential parity soaks and instead enforce non-substitutable dual-track Rising-Tide evidence combining Track A live `/dev/kvm` `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`) with Track B `fresh_physical_host >= 2`, mandatory non-empty `non_claims`, passing `mneme check docs/architecture.mneme --strict --json`, and all `kiln2` Day-0 ceilings (`<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores `ignore = []`, zero Python/POSIX).

#### Scenario: Live two-host Mantle-native Aspen cluster paired with passing Track A `chaoscontrol-explore` admits greenfield qualification

r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification.accepted]
- GIVEN healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` running on both `britton-desktop` and `aspen3` from `/mantle/store` static `x86_64-unknown-linux-musl` binaries (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, `NRestarts == 0`), passing live `/dev/kvm` Track A `chaoscontrol-explore` evidence (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`), mandatory non-empty `non_claims`, and passing `mneme check docs/architecture.mneme --strict --json`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` and `kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh-physical-host` execute
- THEN both gates MUST emit deterministic BLAKE3 receipts confirming `greenfield_qualified = true`, `promoted = true`, `fresh_physical_host >= 2`, `chaoscontrol_vm_passed = true`, and exit `0`.

#### Scenario: Single-host collapse, service restart, unreachable Aspen/vault service, Nix/SQLite artifact, failing Track A, or provenance substitution fails closed

r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification.rejected]
- GIVEN a qualification receipt or live host probe reporting fewer than 2 distinct physical hosts or duplicate routable addresses, `NRestarts > 0`, a non-`/mantle/store` or Nix-linked binary (`nix_invocations > 0` or `nix_store_elf_refs_remaining > 0`), an unreachable `molten.service` / `molten-fabric.service` / `aspen-vault.service`, local SQLite usage, missing or failing Track A `chaoscontrol-explore` evidence (`bugs_found > 0` or `exit_code != 0`), empty `non_claims`, or `cassette_replay` / VM provenance substitution
- WHEN `checks/shadow-convergence/verify.nu --strict --json` or `kiln2 rising-tide-check` evaluates the evidence
- THEN admission MUST fail closed with explicit violation diagnostics and non-zero exit without marking `greenfield_qualified = true`.

### Requirement: Live five-domain Aspen-native cross-host functional verification and dual-track qualification digest

r[kiln2.rising_tide.five_domain_aspen_native_qualification] Track B live greenfield qualification MUST prove live cross-host Multi-Raft consensus and replication across `>= 2` physical hosts (`britton-desktop` and `aspen3`) for all five `kiln2` native domains without consulting broken legacy `kiln-fleet`: (1) `claims` acquire/touch/renew/transfer/release lifecycle plus fail-closed overlap rejection, (2) `host_drains` FSM transitions plus fail-closed `Uncertain` halt, (3) `merge_train` proof-carrying admission, (4) `cockpit_gui_dtos` 17-type Kamacite `COCKPIT_DTO_SCHEMA_BLAKE3` pinning and monotonic stream progression, and (5) `cairn_lifecycle` DAG ingestion. The verified five-domain functional receipt (`evidence/phase2-greenfield-five-domain-functional.json`) MUST be paired with non-substitutable Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`) evidence and mandatory non-empty `non_claims` in `evidence/phase2-dual-track-qualification.json` to emit a deterministic BLAKE3 qualification digest admitted by `kiln2 cutover-gate`, while maintaining `<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), zero local SQLite, zero Nix, and zero Python/POSIX.

#### Scenario: Passing five-domain cross-host functional proof paired with Track A `chaoscontrol-explore` emits an admitted qualification digest

r[kiln2.rising_tide.five_domain_aspen_native_qualification.accepted]
- GIVEN `evidence/phase2-greenfield-five-domain-functional.json` recording live cross-host Multi-Raft consensus and replication passes across all five `kiln2` native domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos` with exact 17-type `COCKPIT_DTO_SCHEMA_BLAKE3` stream monotonicity, and `cairn_lifecycle`) on both `britton-desktop` and `aspen3` with `NRestarts == 0`, paired with passing live `/dev/kvm` Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found == 0`, `exit_code == 0`) evidence and non-empty `non_claims`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` emits `evidence/phase2-dual-track-qualification.json` and its BLAKE3 qualification digest is supplied to `kiln2 cutover-gate`
- THEN `five_domain_functional_pass` MUST be `true`, `verify.nu` MUST exit `0`, and `kiln2 cutover-gate` MUST admit the Phase 2 qualification digest with zero functional or provenance violations.

#### Scenario: Any failing or omitted native domain, schema/monotonicity drift, or missing Track A `chaoscontrol-explore` evidence fails closed

r[kiln2.rising_tide.five_domain_aspen_native_qualification.rejected]
- GIVEN a greenfield functional receipt where any of the five domains (`claims`, `host_drains`, `merge_train`, `cockpit_gui_dtos`, or `cairn_lifecycle`) fails or is omitted, fails cross-host replication verification, accepts overlapping claims or skips `Uncertain` halt, breaks `COCKPIT_DTO_SCHEMA_BLAKE3` or stream cursor monotonicity, omits or fails Track A `chaoscontrol-explore` (`deterministic_chaoscontrol_vm`, `bugs_found > 0` or `exit_code != 0`), or omits `non_claims`
- WHEN `checks/shadow-convergence/verify.nu --strict --json` or `kiln2 cutover-gate` evaluates the qualification bundle
- THEN admission MUST fail closed (`five_domain_functional_pass = false` / `admitted = false`) with explicit domain or provenance diagnostics and exit non-zero without emitting an admitted Phase 2 qualification digest.
