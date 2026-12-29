## Why

Today, even routine non-TCB Cairn changes in `OnixResearch/kiln2` require manual human diff review before landing, creating an operator bottleneck on changes whose correctness is already mechanically verified by Rust non-placeholder types, Nickel evaluation-time contracts, static shift-left analyzers, supply-chain bans, and epistemic architecture checks. Conversely, high-risk changes touching the Constitutional Trusted Computing Base (`CONSTITUTIONAL_TCB_FILES` and `CONSTITUTIONAL_TCB_PREFIXES`) must never slip through an ad-hoc approval or stale diff hash; they require durable, content-addressed human authorization backed by negative-DENY proof.

Wave 9 inverts the review model in `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl`: routine non-TCB Cairns auto-admit and auto-land through `lattice orchestration` once every deterministic verification gate passes, while any Cairn touching `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (`deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, `crates/kiln-conformance/`, and frozen `kiln-domain` modules) is deterministically diverted into a hash-bound durable `lattice approvals` / `lattice orchestration approve` gate requiring explicit operator `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by Ban-5 negative-deny tests. This keeps human review strictly focused on Constitutional TCB boundaries while upholding all `kiln2` compile-time invariants (`<= 8` crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates, `#![forbid(unsafe_code)]`, `Blake3Hex64::parse_non_placeholder_wire`, `contracts/ouroboros-contracts.ncl`, `deny.toml` `ignore = []` with `[bans]` `ed25519-dalek:<3.0.0` and `curve25519-dalek:<5.0.0`, `0` CVEs, `0` Octet/Vein findings, `mneme check --strict --json`, Mantle-only builds, and mandatory non-empty `non_claims`).

## What Changes

- Extend `contracts/ouroboros-contracts.ncl` with compile/eval-time Nickel contracts for autonomous non-TCB landing eligibility and hash-bound TCB approval bindings (`OuroborosWorkflow`, `NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry`, `NonEmptyStringArray`, plus TCB approval record contracts binding candidate generation, Cairn receipt hash, and workflow content hash) so synthetic placeholder digests, hardcoded host paths, forbidden shell glue, and unbounded retries fail at `lattice pre-commit nickel-check` / `mantle eval` time before execution.
- Extend `crates/kiln-cli` (`ouroboros_daemon.rs`, `commands.rs`, `main.rs`) to emit deterministic `lattice orchestration` auto-land handoff receipts for verified non-TCB Cairns once Rust `Blake3Hex64::parse_non_placeholder_wire` parsing, Nickel `OuroborosWorkflow` validation, `cargo-octet guard --pure-core`, `vein` schema-drift checks, `cargo deny check advisories` / `cargo deny check bans`, and `mneme check docs/architecture.mneme --strict --json` all pass with zero findings, removing human diff review from routine non-TCB changes.
- Route every Cairn whose changed paths intersect `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (`deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, `crates/kiln-conformance/`, and frozen `kiln-domain` modules) into a hash-bound durable `lattice approvals` / `lattice orchestration approve` gate in `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl`.
- Enforce fail-closed hash-binding verification on operator TCB approvals: the durable `lattice approvals` record MUST match the exact non-placeholder `Blake3Hex64::parse_non_placeholder_wire` candidate generation, Cairn receipt hash, and TCB diff digest, AND carry `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban-5 negative-deny tests; any unapproved (`None`, `HumanOnly`), tampered, or stale-hash approval fails closed without emitting `land_argv`.
- Preserve mandatory non-empty `non_claims` on every autonomous landing and TCB escalation receipt, single-channel `ouroboros/cairn-*` isolation, circuit-breaker retry ceiling (`MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT = 2`), and strict workspace ceilings (`<= 8` crates, `<= 12_000` shipped prod LOC).

## Impact

- **Files**: `crates/kiln-cli/src/ouroboros_daemon.rs`, `crates/kiln-cli/src/commands.rs`, `crates/kiln-cli/src/main.rs`, `contracts/ouroboros-contracts.ncl` (plus `contracts/cockpit-gui-dto/` schema checks if receipt fields surface to projections).
- **Invariants & Testing**:
  - `cargo test -p kiln-cli -p kiln-conformance --locked`
  - `cargo clippy -p kiln-cli --all-targets --locked -- -D warnings`
  - `lattice pre-commit nickel-check --typecheck contracts/ouroboros-contracts.ncl`
  - `cargo-octet guard --pure-core` (4/7 pure-core crates, `0` findings)
  - `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` (`0` findings)
  - `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `deny.toml` `ignore = []`, `[bans]` `ed25519-dalek:<3.0.0` and `curve25519-dalek:<5.0.0`)
  - `mneme check docs/architecture.mneme --strict --json` (`consistent: true`, `0` diagnostics)
  - `rustfmt --edition 2024 --check crates/kiln-cli/src/*.rs`
  - `nu scripts/vein_octet_precommit.nu all` and Ban-5 negative-deny tests proving unapproved, `HumanOnly`, placeholder-hash, and stale-hash TCB approvals fail closed.
