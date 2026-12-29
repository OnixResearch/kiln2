## Context

`crates/kiln-domain/src/rsi.rs` defines the pure `#![no_std]` Anti-Goodhart RSI promotion gate (`evaluate_anti_goodhart_rsi_gate`, `evaluate_pareto_dominance`, `RsiMetricsVector`, `PairedTrialSample`, `RsiVerificationEvidence`, `RsiPromotionVerdict`) backed by `campaign-core`, while `workflows/rsi-campaign.ncl` defines the `kiln2-rsi-campaign` Lattice DAG (`mneme-architecture-check` -> parallel `cockpit-kamacite-dto` + `cairn-spec-validate` -> `rsi-anti-goodhart-gate` via `kiln2 rsi-gate` -> conditional `route-rsi-promoted` -> `emit-seven-pillar-status`) checked by `contracts/ouroboros-contracts.ncl` (`OuroborosWorkflow`). Simultaneously, `docs/architecture.mneme` records the ratified epistemic model of `kiln2`'s 8 crates, 7 native pillars, and inertial policies, verified zero-write by `mneme check docs/architecture.mneme --strict --json`.

Wave 10 turns these existing components into a closed, fail-closed overnight self-improvement and institutional-memory harness inside `crates/kiln-conformance` and `docs`: idle compute runs scheduled subtractive RSI campaigns consuming `vein` duplicate/drift findings and `cargo-octet` shift-left findings to propose LOC-reducing, compile-time-hardening Cairns, while every failed Lattice run exports an incident via `lattice runs export-incident` into `docs/architecture.mneme` epistemic guards and `crates/kiln-conformance` / `lattice sim` regression fixtures.

## Decisions

### Decision: Subtractive-only RSI proposal admission with strict multi-axis Pareto and double-bootstrap Bao fixed-point gating

**Choice:** Gate every overnight RSI candidate proposed from `vein` duplicate/drift findings or `cargo-octet` shift-left findings inside `workflows/rsi-campaign.ncl` + `kiln2 rsi-gate` and verify the full end-to-end invariant in `crates/kiln-conformance`:
- Every digest (`incident_fingerprint`, `trusted_verifier_gen`, `candidate_gen`, `sealed_holdout_bao_root`, `stage1_bao_root`, `stage2_bao_root`) MUST parse via `Blake3Hex64::parse_non_placeholder_wire`, with `trusted_verifier_gen != candidate_gen`.
- Multi-axis paired Pareto dominance (`>= MIN_PAIRED_SEEDS = 3` deterministic seeds) MUST show zero regression on all four axes (`shipped_prod_loc`, `vein_duplicate_groups`, `eval_p95_micros`, `preserves_wire_bytes`) and strict improvement on at least one axis across every seed, rejecting additive bloat or single-metric Goodhart trade-offs.
- Security & soundness evidence MUST satisfy `octet_no_weaker_drift = true`, `mutant_kill_rate_bps == REQUIRED_MUTANT_KILL_BPS (10_000)`, `sealed_holdout_passed = true` against the frozen out-of-band holdout Bao root, `stage1_bao_root == stage2_bao_root` (double-bootstrap fixed-point equality), `0` CVEs with `deny.toml` `ignore = []` and `[bans]` (`ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `<= 8` crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates, and mandatory non-empty `non_claims`.

**Rationale:** Requiring strict multi-axis Pareto dominance plus 100% mutant kill, sealed holdout verification, and Stage-1 == Stage-2 Bao equality makes proxy gaming and silent check weakening mathematically inadmissible during unattended idle-compute campaigns.

### Decision: Deterministic `lattice runs export-incident` -> `docs/architecture.mneme` + `kiln-conformance` / `lattice sim` feedback loop

**Choice:** Standardize a deterministic incident-ingestion contract that transforms structured outputs from `lattice runs export-incident` into two synchronized artifacts:
1. An epistemic guard assertion/rule in `docs/architecture.mneme` (scoped under `project:kiln2-architecture`, referencing the non-placeholder `Blake3Hex64::parse_non_placeholder_wire` incident fingerprint and affected workflow/contract invariant) verified by `mneme check docs/architecture.mneme --strict --json` (`consistent: true`, `0` diagnostics).
2. A negative-DENY regression fixture in `crates/kiln-conformance` coupled with a `lattice sim --all-branches` workflow branch check so the exact failure class is deterministically reproduced and permanently rejected on future runs.

**Rationale:** Capturing incidents simultaneously in Mneme's epistemic model and in executable `kiln-conformance` + `lattice sim` fixtures prevents institutional amnesia and ensures future overnight RSI proposals cannot reintroduce previously observed failure modes.

### Decision: Constitutional TCB freeze enforcement on `crates/kiln-conformance/` updates

**Choice:** Because `crates/kiln-conformance/` is listed in `CONSTITUTIONAL_TCB_PREFIXES`, any overnight RSI campaign or incident-guard update touching `crates/kiln-conformance/` MUST NOT self-land autonomously; it MUST carry `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban-5 negative-deny tests proving that weakening any RSI law, injecting a contradictory Mneme guard, or omitting `HumanWithBan5NegativeDeny` fails closed.

**Rationale:** Preserves three-party separation between the proposer, the frozen conformance evaluator, and human TCB authorization.

## Risks / Trade-offs

- **Goodharting via metric-axis substitution or weak synthetic mutants**: An automated RSI proposer could shrink LOC by deleting defensive checks or weakening test suites. Mitigation: enforce `octet_no_weaker_drift = true`, `mutant_kill_rate_bps == 10_000` (100%), sealed out-of-band holdout Bao root verification (`kiln2_N` evaluator isolated from `kiln2_{N+1}` candidate), and Stage-1 == Stage-2 Bao fixed-point equality in `crates/kiln-conformance/tests/rsi_anti_goodhart.rs`.
- **Contradictory or noisy Mneme rules breaking `docs/architecture.mneme`**: Naive auto-export of transient failures into `docs/architecture.mneme` could introduce logical contradictions or non-deterministic noise. Mitigation: deduplicate by non-placeholder `Blake3Hex64::parse_non_placeholder_wire` incident fingerprint, require reproducible failure-class fixtures under `lattice sim --all-branches`, and gate every update on `mneme check docs/architecture.mneme --strict --json` returning `consistent: true` with `0` diagnostics.
- **Conformance harness LOC growth approaching the `<= 12_000` workspace ceiling**: Adding verbose fixture builders in `crates/kiln-conformance/src/` could erode headroom. Mitigation: keep production harness helpers concise and data-driven, place scenario fixtures in `crates/kiln-conformance/tests/`, and assert `production_rust_loc_within_ceiling` (`<= 12_000`) and `workspace_crate_count_within_ceiling` (`<= 8`) in `repo_invariants.rs`.
