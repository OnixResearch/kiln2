## Context

`crates/kiln-cli/src/ouroboros_daemon.rs` already evaluates `kiln_domain::evaluate_cairn_only_self_build` and classifies changes into `DaemonCycleOutcome::{LandedReady, EscalatedTcbApprovalRequired, CircuitOpenEscalation, Rejected}` with deterministic `Blake3Hex64` digests and mandatory non-empty `non_claims`. Meanwhile, `contracts/ouroboros-contracts.ncl` enforces compile/eval-time Nickel contracts (`OuroborosWorkflow`, `NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry`, `NonEmptyStringArray`) against synthetic placeholder digests, hardcoded host paths, forbidden shell glue, and unbounded retries.

However, the boundary between autonomous non-TCB landing and human TCB governance still relies on manual review discipline outside `lattice orchestration`. Wave 9 codifies review inversion directly across `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl`: non-TCB Cairns that satisfy the complete deterministic verification bundle auto-admit and auto-land through `lattice orchestration`, whereas any Cairn touching `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (`deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, `crates/kiln-conformance/`, and frozen `kiln-domain` modules) is diverted to a hash-bound durable `lattice approvals` / `lattice orchestration approve` gate.

## Decisions

### Decision: Autonomous non-TCB auto-landing gated strictly on the complete deterministic proof bundle

**Choice:** Allow `kiln-cli` (`ouroboros-daemon` and landing handoff subcommands) and `contracts/ouroboros-contracts.ncl` to admit and emit executable `lattice orchestration` landing actions for non-TCB Cairns with zero human diff review ONLY when all six verification gates pass concurrently:
1. Rust wire digest validation via `Blake3Hex64::parse_non_placeholder_wire` (rejecting malformed or repeated-hex placeholder digests) plus previous-generation verifier separation (`trusted_verifier_gen != candidate_gen`) and `ouroboros/cairn-*` channel isolation.
2. Nickel `OuroborosWorkflow` contract evaluation (`lattice pre-commit nickel-check --typecheck contracts/ouroboros-contracts.ncl` and `mantle eval`).
3. `cargo-octet` shift-left and `--pure-core` audit across 4/7 pure-core crates (`0` findings).
4. `vein` same-repo duplication and cross-language schema-drift check (`0` findings).
5. `cargo deny check advisories` and `cargo deny check bans` enforcing `0` CVEs, `deny.toml` `ignore = []`, and compile-time `[bans]` (`ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`).
6. `mneme check docs/architecture.mneme --strict --json` returning `consistent: true` with `0` diagnostics.

**Rationale:** Shifting verification into compile-time Rust types, Nickel contracts, and deterministic analyzers eliminates routine human diff-review bottlenecks without weakening any Day-0 invariant (`<= 8` crates, `<= 12_000` shipped prod LOC, `#![forbid(unsafe_code)]`, Mantle-only builds, mandatory non-empty `non_claims`).

### Decision: Hash-bound durable `lattice approvals` / `lattice orchestration approve` gate for Constitutional TCB paths

**Choice:** Whenever `kiln_domain::is_constitutional_tcb_path` matches any changed path against `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (`deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, `crates/kiln-conformance/`, or frozen `kiln-domain` modules), `kiln-cli` MUST refuse autonomous landing and emit a hash-bound `EscalatedTcbApprovalRequired` payload keyed by a domain-separated `Blake3Hex64` approval target digest (`candidate_gen`, `cairn_receipt_hash`, `workflow_content_hash`, sorted `tcb_paths`). Resumption via `lattice approvals` / `lattice orchestration approve` MUST verify:
- exact digest equality against the live candidate's parsed `Blake3Hex64::parse_non_placeholder_wire` target digest (failing closed on any stale or replayed approval hash),
- explicit operator identity declared in the Nickel authority policy (`NonEmptyStringArray`), and
- `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban-5 negative-deny test evidence (rejecting both `None` and `HumanOnly`).

**Rationale:** Binding durable Lattice approval state to exact cryptographic hashes prevents TOCTOU drift between what an operator approved and what actually lands, while requiring `HumanWithBan5NegativeDeny` guarantees every TCB edit proves its fail-closed rejection paths.

### Decision: Keep `crates/kiln-cli` thin and preserve workspace LOC and pure-core ceilings

**Choice:** Place reusable pure domain predicates in existing `kiln-domain` APIs without modifying frozen `kiln-domain` TCB files in this Wave, keep `crates/kiln-cli` strictly a thin CLI/adapter layer delegating domain classification to `kiln_domain::evaluate_cairn_only_self_build`, and encode workflow/approval schema invariants directly in `contracts/ouroboros-contracts.ncl` so total workspace shipped prod LOC remains strictly `<= 12_000` across `<= 8` crates with zero new crates and zero Nix/Python/POSIX glue.

**Rationale:** Respects narrow footprint ownership (`crates/kiln-cli`, `contracts`), avoids unnecessary TCB churn in `kiln-domain`, and prevents adapter bloat.

## Risks / Trade-offs

- **False-positive autonomous admission if a gate check is omitted or spoofed**: If `kiln-cli` accepts an unverified boolean flag without binding gate evidence digests, an incomplete non-TCB run could auto-land. Mitigation: represent every required gate (`octet`, `vein`, `cargo_deny_bans`, `mneme_strict`, `nickel_contracts`, `bao_attestation`) explicitly in the typed receipt and Nickel `OuroborosWorkflow` contract, parse all digests via `Blake3Hex64::parse_non_placeholder_wire`, fail closed if any gate is false or missing, and include explicit `non_claims` delimiting what local admission does not attest.
- **Stale approval reuse across successive TCB edits**: Reusing an earlier operator approval ID after rebasing or editing a TCB file would defeat hash binding. Mitigation: compute the approval target digest over `candidate_gen`, `cairn_receipt_hash`, `workflow_content_hash`, and canonical sorted `tcb_paths`, and verify equality on both enqueue and `lattice orchestration approve` resumption with dedicated Ban-5 negative-deny tests.
- **Contract duplication between `contracts/ouroboros-contracts.ncl` and `deploy/ouroboros-orchestration.ncl`**: Divergent Nickel contracts could drift. Mitigation: define reusable non-placeholder digest and TCB approval contract primitives in `contracts/ouroboros-contracts.ncl` and validate via `lattice pre-commit nickel-check --typecheck` and `vein` schema-drift checks.
