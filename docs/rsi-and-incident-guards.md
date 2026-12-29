# `kiln2` Overnight Subtractive RSI Campaigns & Mneme Incident Guard Runbook

This runbook governs the two closed-loop self-improvement and institutional-memory harnesses in `OnixResearch/kiln2`:

1. **Scheduled idle-compute subtractive RSI campaigns** (`workflows/rsi-campaign.ncl` + `kiln2 rsi-gate` + `crates/kiln-conformance`) that ingest `vein` duplicate/schema-drift findings and `cargo-octet` shift-left findings to propose strictly LOC-reducing, compile-time-hardening Cairns.
2. **Automated incident-to-guard feedback loop** (`lattice runs export-incident` -> `docs/architecture.mneme` + `crates/kiln-conformance` + `lattice sim --all-branches`) that turns verified Lattice workflow failures into permanent epistemic guards and negative-DENY regression fixtures.

- **Governing specs:** `r[kiln2.domain_authority.overnight_subtractive_rsi_campaigns]` and `r[kiln2.domain_authority.mneme_incident_guard_feedback_loop]`
- **Ratified Mneme contract:** `docs/architecture.mneme` (`scope project:kiln2-architecture`, `subtractive_rsi_campaign`, `incident_guard_loop`, `conformance_tcb_freeze`, `incident_guard_policy`, `conformance_tcb_policy`)
- **Workflow & contract enforcement:** `workflows/rsi-campaign.ncl` bound to `contracts/ouroboros-contracts.ncl` (`OuroborosWorkflow`, `NonPlaceholderCommand`, `NonPlaceholderHex64`)
- **Command hygiene:** All commands below use Nushell (`nu`), `kiln2`, `mneme`, `lattice`, `vein`, `cargo-octet`, `cairn`, and `mantle` only. Zero Nix invocations, zero Python/POSIX shell glue, zero hardcoded host paths, zero synthetic repeated-hex placeholder digests, and zero secrets.

---

## 1. Scheduled Overnight Subtractive RSI Campaigns

Overnight idle-compute runs harvest actionable simplification targets from `vein` and `cargo-octet` and evaluate every proposed Cairn through `workflows/rsi-campaign.ncl` and `kiln2 rsi-gate`:

### 1.1 Finding Discovery (`vein` + `cargo-octet`)

Collect candidate simplification and compile-time-hardening triggers before opening a Cairn channel (`ouroboros/cairn-<slug>`):

```nu
vein . --include-same-repo --check-schema-drift --fail-on-schema-drift
nu scripts/vein_octet_precommit.nu octet-guard --mode pure-core
nu scripts/vein_octet_precommit.nu octet-seams
```

Every campaign input (`SubtractiveRsiCampaignInput` in `crates/kiln-conformance/src/qualification.rs`) MUST carry at least one concrete `RsiTriggerFinding` sourced from `VeinDuplicateCluster`, `VeinSchemaDrift`, or `CargoOctetShiftLeft` with a safe relative repository path.

### 1.2 Six Non-Substitutable Anti-Goodhart Promotion Laws

Every candidate evaluated by `kiln2 rsi-gate` (`kiln_domain::evaluate_anti_goodhart_rsi_gate`) and `crates/kiln-conformance` (`evaluate_subtractive_rsi_campaign`) MUST satisfy all six laws simultaneously or fail closed (`promoted = false`):

| # | Anti-Goodhart Law | Enforced Invariant | Fail-Closed Condition |
|---|---|---|---|
| 1 | **Multi-axis paired Pareto dominance** | `>= 3` deterministic paired seeds (`MIN_PAIRED_SEEDS = 3`); zero regression on all four `RsiMetricsVector` axes (`shipped_prod_loc`, `vein_duplicate_groups`, `eval_p95_micros`, `preserves_wire_bytes`); strict improvement on at least one axis across every seed | Any axis regression on any seed, exact tie/noise, or `< 3` paired seeds |
| 2 | **100% mutant kill & non-weaker Octet drift** | `mutant_kill_rate_bps == 10_000` (`REQUIRED_MUTANT_KILL_BPS`) and `octet_no_weaker_drift == true` | Any surviving mutant (`< 10_000` bps) or weaker Octet semantic drift |
| 3 | **Sealed out-of-band holdout oracle** | `sealed_holdout_passed == true` against frozen `expected_holdout_bao_root` (`kiln2_N` verifier isolated from `kiln2_{N+1}` candidate, `trusted_verifier_gen != candidate_gen`) | Holdout failure, root mismatch, or self-attestation (`trusted_verifier_gen == candidate_gen`) |
| 4 | **Double-bootstrap Bao fixed-point equality** | `stage1_bao_root == stage2_bao_root` | Any Stage-1 vs Stage-2 Bao root divergence |
| 5 | **Non-placeholder digest & contract compliance** | Every digest parses via `Blake3Hex64::parse_non_placeholder_wire`; `workflows/rsi-campaign.ncl` binds `contracts/ouroboros-contracts.ncl` (`OuroborosWorkflow`); mandatory non-empty `non_claims` | Repeated-byte placeholder digest, malformed hex, missing contract binding, or empty/blank `non_claims` |
| 6 | **Day-0 architectural & supply-chain ceilings** | `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates, `#![forbid(unsafe_code)]`, `0` CVEs (`deny.toml` `ignore = []` + `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` Octet/Vein findings, Mantle-only build | Any ceiling breach, additive LOC bloat, CVE, or missing crypto ban |

### 1.3 Running the RSI Workflow & Gate

Validate the Lattice DAG and execute the live promotion gate with zero shell glue:

```nu
lattice lint workflows/rsi-campaign.ncl --strict
lattice plan workflows/rsi-campaign.ncl
lattice sim workflows/rsi-campaign.ncl --all-branches
nu scripts/cairn_self_build.nu live-gate rsi-gate
```

---

## 2. Deterministic `lattice runs export-incident` -> Mneme & Conformance Regression Loop

Whenever a Lattice workflow run fails, convert the failure deterministically into permanent institutional memory so the same failure class can never silently recur.

### 2.1 Exporting a Failed Run (`lattice.run-incident.v1`)

Export both the Mneme incident record and the paired `lattice sim` regression fixture from the persisted failed run:

```nu
lattice runs export-incident \
  --run-id $failed_run_id \
  --out $incident_json_path \
  --sim-out $sim_fixture_json_path \
  --json
```

### 2.2 Deterministic Incident Fingerprint -> Mneme Guard Mapping

Every exported `IncidentGuardExport` (`schema = "lattice.run-incident.v1"`) is keyed and deduplicated strictly by its non-placeholder `Blake3Hex64` incident fingerprint:

1. **Parse and reject placeholders:** Parse `incident_fingerprint_wire` exclusively via `Blake3Hex64::parse_non_placeholder_wire`. Repeated-byte synthetic digests and malformed hex fail closed immediately.
2. **Derive deterministic Mneme guard ID:** Compute `mneme_guard_id = "p_inc_<first-12-hex-chars>"` from `fingerprint.to_hex()` (`expected_incident_mneme_guard_id` in `crates/kiln-conformance/src/manifests.rs`). Deduplicating by this deterministic ID prevents duplicate or noisy rules for repeated occurrences of the same failure class.
3. **Synthesize ratified guard in `docs/architecture.mneme`:** Add a non-contradictory `propose <mneme_guard_id>: ...` + `ratify <mneme_guard_id> by architecture-owner because "..."` entry scoped under `scope project:kiln2-architecture` referencing the fingerprint and invariant.
4. **Verify dual-layer Mneme consistency (zero-write):** Both `shadow` and `certain` layers MUST report `"consistent": true` and `0` diagnostics before any guard update is admitted:

```nu
mneme check docs/architecture.mneme --strict --json
mneme check docs/architecture.mneme --layer certain --strict --json
```

5. **Bind synchronized regression fixture:** Pair the Mneme guard with a `LatticeSimRegressionFixture` (`scenarios_total >= 1`, `scenarios_completed == scenarios_total`, `deadlocked_count == 0`, `branch_coverage_pct == 100`) verified under `lattice sim <workflow> --all-branches` and a named negative-DENY test in `crates/kiln-conformance/tests/` plus mandatory non-empty `non_claims`.

### 2.3 Ingestion Verification Entrypoint

`crates/kiln-conformance/src/manifests.rs` enforces this contract via `verify_incident_guard_ingestion(&export)`, returning a content-addressed `VerifiedIncidentGuardReceipt` on success and failing closed on:
- Wrong schema (anything other than `"lattice.run-incident.v1"`)
- Malformed or repeated-byte placeholder `Blake3Hex64` fingerprint
- Non-deterministic or mismatched `mneme_guard_id` (`!= p_inc_<first12hex>`)
- Inconsistent Mneme check (`consistent == false`), non-empty `diagnostics`, or wrong scope
- Missing `sim_regression_fixture`, mismatched workflow/failure class, deadlocked simulation (`deadlocked_count > 0`), or `< 100%` branch coverage
- Missing or whitespace-only `non_claims`

---

## 3. Constitutional TCB Freeze for `crates/kiln-conformance/`

`crates/kiln-conformance/` is listed in `kiln_domain::CONSTITUTIONAL_TCB_PREFIXES` alongside `checks/octet-anti-theater/` and `verification/vermilion/`. Neither an overnight subtractive RSI campaign nor an automated incident-guard export may autonomously mutate `crates/kiln-conformance/`.

- **Required attestation:** Every mutation touching `crates/kiln-conformance/` MUST be gated through `verify_tcb_conformance_mutation_gate` (backed by production `kiln_domain::evaluate_ouroboros_proposal`) with:
  1. `TcbApprovalAttestation::HumanWithBan5NegativeDeny` (both `None` and `HumanOnly` MUST fail closed with `HumanApprovalRequired`)
  2. Non-empty Ban-5 negative-deny proof test names exercising production entrypoints (proving that weakening any RSI law, injecting an inconsistent Mneme guard, supplying a placeholder fingerprint, omitting a regression fixture, or omitting `HumanWithBan5NegativeDeny` fails closed)
  3. Non-placeholder `Blake3Hex64` digests (`trusted_verifier_gen != candidate_gen`) and non-empty `non_claims`

---

## 4. Full Gate & Verification Playbook

Run all conformance, static analysis, Mneme dual-layer, Lattice DAG, Vein, Octet, and supply-chain checks before landing any change (always isolating `CARGO_TARGET_DIR` to temporary storage and deleting it on exit):

```nu
with-env {
  CARGO_TARGET_DIR: "/tmp/kiln2-rsi-guard-verify"
  CARGO_INCREMENTAL: "0"
  TMPDIR: "/tmp"
} {
  try {
    cargo test -p kiln-conformance --locked
    cargo clippy -p kiln-conformance --all-targets --locked -- -D warnings
    rustfmt --edition 2024 --check crates/kiln-conformance/src/*.rs crates/kiln-conformance/tests/*.rs
    mneme check docs/architecture.mneme --strict --json
    mneme check docs/architecture.mneme --layer certain --strict --json
    lattice lint workflows/rsi-campaign.ncl --strict
    lattice plan workflows/rsi-campaign.ncl
    lattice sim workflows/rsi-campaign.ncl --all-branches
    cargo deny check advisories
    cargo deny check bans
    nu scripts/vein_octet_precommit.nu all
  } catch {|err|
    rm -rf /tmp/kiln2-rsi-guard-verify
    error make { msg: $err.msg }
  }
  rm -rf /tmp/kiln2-rsi-guard-verify
}
```
