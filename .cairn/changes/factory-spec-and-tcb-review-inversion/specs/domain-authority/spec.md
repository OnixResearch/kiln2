## ADDED Requirements

### Requirement: Autonomous non-TCB Cairn auto-admission and `lattice orchestration` landing without human diff review

r[kiln2.domain_authority.autonomous_non_tcb_lattice_landing] `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl` MUST auto-admit and emit deterministic `lattice orchestration` auto-land handoff receipts for routine non-TCB Cairns on `ouroboros/cairn-*` channels without requiring human diff review once every deterministic verification gate passes: Rust non-placeholder digest parsing via `Blake3Hex64::parse_non_placeholder_wire`, previous-generation verifier separation (`trusted_verifier_gen != candidate_gen`), Nickel `OuroborosWorkflow` contract evaluation (`NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry`, `NonEmptyStringArray`), `cargo-octet` shift-left and `--pure-core` verification across 4/7 pure-core crates (`0` findings), `vein` duplication and schema-drift verification (`0` findings), `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `deny.toml` `ignore = []`, `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), and `mneme check docs/architecture.mneme --strict --json` (`consistent: true`, `0` diagnostics). Every emitted receipt MUST carry mandatory non-empty `non_claims` and uphold `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `#![forbid(unsafe_code)]`, and Mantle-only builds with zero Nix, Python, or POSIX shell glue.

#### Scenario: Verified non-TCB Cairn auto-admits and hands off to `lattice orchestration` without human diff review

r[kiln2.domain_authority.autonomous_non_tcb_lattice_landing.accepted]
- GIVEN a non-TCB Cairn on an `ouroboros/cairn-*` channel whose changed files stay strictly within its declared footprint and touch zero paths in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES`, with valid distinct non-placeholder `Blake3Hex64::parse_non_placeholder_wire` digests (`trusted_verifier_gen != candidate_gen`), passing `contracts/ouroboros-contracts.ncl` `OuroborosWorkflow` validation, `0` `cargo-octet` (`--pure-core` on 4/7 crates) and `vein` findings, passing `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `ignore = []`), and `mneme check --strict --json` (`consistent: true`, `0` diagnostics)
- WHEN `kiln-cli` evaluates the Cairn through `ouroboros-daemon` and validates the orchestration contract via `contracts/ouroboros-contracts.ncl`
- THEN `kiln-cli` MUST return `DaemonCycleOutcome::LandedReady` with deterministic `cycle_digest`, populated `lattice orchestration` / `cairn land` execution arguments, `claim_released = true`, and mandatory non-empty `non_claims`, requiring zero human diff review.

#### Scenario: Failing gate, placeholder digest, contract violation, or self-attestation blocks autonomous landing fail-closed

r[kiln2.domain_authority.autonomous_non_tcb_lattice_landing.rejected]
- GIVEN a non-TCB Cairn where any required gate fails (`cargo-octet`, `vein`, `cargo deny check bans`, `mneme check --strict`, or `contracts/ouroboros-contracts.ncl` `OuroborosWorkflow` contract evaluation), OR where any digest fails `Blake3Hex64::parse_non_placeholder_wire` (including synthetic repeated-hex placeholder digests), OR where `candidate_gen == trusted_verifier_gen`, an out-of-footprint file is modified, or `prior_attempts >= MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT`
- WHEN `kiln-cli` evaluates autonomous landing eligibility or Nickel evaluates `contracts/ouroboros-contracts.ncl`
- THEN admission MUST fail closed (`DaemonCycleOutcome::Rejected`, `DaemonCycleOutcome::CircuitOpenEscalation`, or Nickel contract error) with empty `land_argv`, `claim_released = true`, and non-empty `non_claims`, preventing autonomous landing.

### Requirement: Hash-bound durable `lattice approvals` gate for Constitutional TCB changes

r[kiln2.domain_authority.durable_lattice_tcb_approval_gate] `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl` MUST route any Cairn touching any path in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (`deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, `crates/kiln-conformance/`, and frozen `kiln-domain` modules) into a hash-bound durable `lattice approvals` / `lattice orchestration approve` gate rather than autonomous landing. Resumption and landing MUST verify an explicit operator approval bound to the exact non-placeholder `Blake3Hex64::parse_non_placeholder_wire` approval target digest (covering `candidate_gen`, `cairn_receipt_hash`, `workflow_content_hash`, and canonical sorted `tcb_paths`) together with `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban-5 negative-deny tests, failing closed on any unapproved (`None` or `HumanOnly`), tampered, or stale-hash attempt while preserving mandatory non-empty `non_claims`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs, and `0` Octet/Vein findings.

#### Scenario: TCB Cairn with matching hash-bound durable `lattice approvals` record and `HumanWithBan5NegativeDeny` attestation is admitted

r[kiln2.domain_authority.durable_lattice_tcb_approval_gate.accepted]
- GIVEN a Cairn modifying one or more paths in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (such as `deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, or a frozen `kiln-domain` module) that passes all deterministic verification gates and presents a durable `lattice approvals` / `lattice orchestration approve` record signed by an authorized operator matching the exact non-placeholder `Blake3Hex64::parse_non_placeholder_wire` target digest alongside `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by Ban-5 negative-deny tests
- WHEN `kiln-cli` validates the durable approval binding and `contracts/ouroboros-contracts.ncl` verifies the orchestration approval schema
- THEN the gate MUST accept the hash-bound operator approval, emit a deterministic verdict digest with mandatory non-empty `non_claims`, and permit controlled landing of the audited TCB Cairn.

#### Scenario: Unapproved, `HumanOnly`, placeholder-hash, or stale-hash TCB approval fails closed

r[kiln2.domain_authority.durable_lattice_tcb_approval_gate.rejected]
- GIVEN a Cairn touching any path in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` evaluated under `TcbApprovalAttestation::None` or `TcbApprovalAttestation::HumanOnly`, OR accompanied by a durable `lattice approvals` record whose approval target digest is stale, mismatched against the live `candidate_gen` / `cairn_receipt_hash` / `tcb_paths`, or rejected by `Blake3Hex64::parse_non_placeholder_wire`
- WHEN `kiln-cli` evaluates `ouroboros-daemon` or `lattice orchestration approve` resumption
- THEN the gate MUST fail closed (`DaemonCycleOutcome::EscalatedTcbApprovalRequired` or `DaemonCycleOutcome::Rejected`) with empty `land_argv`, `claim_released = true`, and mandatory non-empty `non_claims`, blocking landing until a fresh hash-bound `HumanWithBan5NegativeDeny` approval is recorded.
