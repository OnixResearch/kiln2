//! Pure-core speculative merge-train batch admission and automatic Ban-5/TCB escalation.
use crate::wave_dispatch::unit_intersects_tcb;
use crate::{def_fns, dto, h_put, wire_enum};
use kiln_domain::Blake3Hex64;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub const MAX_SPECULATIVE_BATCH_SIZE: usize = 8;
pub const SPECULATIVE_DISPATCH_SCHEMA: &str = "kiln2.speculative-train-dispatch.v1";
wire_enum! { pub enum RepoTier(as_str) { CoreInfra => "core-infra", Kernel => "kernel", Factory => "factory", LabApp => "lab-app", Ui => "ui" } }
dto! {
    pub struct ProofReceiptRef { pub receipt_id: String, pub verifier: String, pub digest: String }
    pub struct SpeculativeTrainItem { pub change_id: String, pub repo: String, pub tier: RepoTier, pub head_digest: String, pub footprint_units: Vec<String>, pub proof_receipts: Vec<ProofReceiptRef> }
    pub struct SpeculativeTrainBatch { pub batch_id: String, pub policy_digest: String, pub items: Vec<SpeculativeTrainItem>, pub non_claims: Vec<String> }
    pub struct DispatchAdmissionPolicy { pub max_batch_size: usize, pub min_proofs_per_item: usize, pub allow_auto_merge_non_tcb: bool, pub require_ban5_for_tcb: bool }
}
use {DispatchRejectReason as R, DispatchRoute as Route};
def_fns! {
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
    pub enum DispatchRejectReason { EmptyField { field: String }, EmptyNonClaims, EmptyBatch, BatchTooLarge { len: usize, max: usize }, InvalidPolicyLimit { requested: usize, hard_max: usize }, DuplicateChangeId { change_id: String }, EmptyFootprint { change_id: String }, WholeRepoScopeForbidden { change_id: String }, MissingProofReceipts { change_id: String, found: usize, required: usize }, InvalidOrPlaceholderDigest { field: String }, Ban5EscalationDisabled }
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
    pub enum DispatchRoute { AutoMergeReady, HumanBan5ApprovalRequired, Rejected(DispatchRejectReason) }
    impl RepoTier { #[must_use] pub const fn is_tcb(self) -> bool { match self { Self::CoreInfra | Self::Kernel | Self::Factory => true, Self::LabApp | Self::Ui => false } } }
    impl DispatchAdmissionPolicy { #[must_use] pub const fn strict_default() -> Self { Self { max_batch_size: MAX_SPECULATIVE_BATCH_SIZE, min_proofs_per_item: 1, allow_auto_merge_non_tcb: true, require_ban5_for_tcb: true } } }
    impl DispatchRoute { #[must_use] pub const fn as_str(&self) -> &'static str { match self { Self::AutoMergeReady => "auto_merge_ready", Self::HumanBan5ApprovalRequired => "human_ban5_approval_required", Self::Rejected(_) => "rejected" } } }
    fn parse_b3_strict(raw: &str) -> Option<Blake3Hex64> { let t = raw.trim(); Blake3Hex64::parse_non_placeholder_wire(t.strip_prefix("blake3:").unwrap_or(t)).ok() }
    #[must_use]
    pub fn evaluate_speculative_dispatch(batch: &SpeculativeTrainBatch, policy: &DispatchAdmissionPolicy) -> Route {
        if !policy.require_ban5_for_tcb { return Route::Rejected(R::Ban5EscalationDisabled); }
        if policy.max_batch_size == 0 || policy.max_batch_size > MAX_SPECULATIVE_BATCH_SIZE { return Route::Rejected(R::InvalidPolicyLimit { requested: policy.max_batch_size, hard_max: MAX_SPECULATIVE_BATCH_SIZE }); }
        if batch.batch_id.trim().is_empty() { return Route::Rejected(R::EmptyField { field: "batch_id".to_owned() }); }
        if parse_b3_strict(&batch.policy_digest).is_none() { return Route::Rejected(R::InvalidOrPlaceholderDigest { field: "policy_digest".to_owned() }); }
        if batch.non_claims.is_empty() || batch.non_claims.iter().any(|c| c.trim().is_empty()) { return Route::Rejected(R::EmptyNonClaims); }
        if batch.items.is_empty() { return Route::Rejected(R::EmptyBatch); }
        if batch.items.len() > policy.max_batch_size { return Route::Rejected(R::BatchTooLarge { len: batch.items.len(), max: policy.max_batch_size }); }
        let (min_proofs, mut seen, mut escalate_ban5) = (policy.min_proofs_per_item.max(1), BTreeSet::new(), !policy.allow_auto_merge_non_tcb);
        for item in &batch.items {
            let cid = item.change_id.trim();
            if cid.is_empty() { return Route::Rejected(R::EmptyField { field: "items.change_id".to_owned() }); }
            if item.repo.trim().is_empty() { return Route::Rejected(R::EmptyField { field: format!("items.{cid}.repo") }); }
            if !seen.insert(cid) { return Route::Rejected(R::DuplicateChangeId { change_id: cid.to_owned() }); }
            if parse_b3_strict(&item.head_digest).is_none() { return Route::Rejected(R::InvalidOrPlaceholderDigest { field: format!("items.{cid}.head_digest") }); }
            if item.footprint_units.is_empty() { return Route::Rejected(R::EmptyFootprint { change_id: cid.to_owned() }); }
            for raw_unit in &item.footprint_units { let u = raw_unit.trim(); if u.is_empty() { return Route::Rejected(R::EmptyFootprint { change_id: cid.to_owned() }); } else if u == "." { return Route::Rejected(R::WholeRepoScopeForbidden { change_id: cid.to_owned() }); } else if unit_intersects_tcb(u) { escalate_ban5 = true; } }
            if item.tier.is_tcb() { escalate_ban5 = true; }
            if item.proof_receipts.len() < min_proofs { return Route::Rejected(R::MissingProofReceipts { change_id: cid.to_owned(), found: item.proof_receipts.len(), required: min_proofs }); }
            for proof in &item.proof_receipts { if proof.receipt_id.trim().is_empty() { return Route::Rejected(R::EmptyField { field: format!("items.{cid}.proof.receipt_id") }); } else if proof.verifier.trim().is_empty() { return Route::Rejected(R::EmptyField { field: format!("items.{cid}.proof.verifier") }); } else if parse_b3_strict(&proof.digest).is_none() { return Route::Rejected(R::InvalidOrPlaceholderDigest { field: format!("items.{cid}.proof.{}", proof.receipt_id.trim()) }); } }
        }
        if escalate_ban5 { Route::HumanBan5ApprovalRequired } else { Route::AutoMergeReady }
    }
    #[must_use]
    pub fn speculative_dispatch_digest(batch: &SpeculativeTrainBatch, route: &Route) -> Blake3Hex64 {
        let mut h = blake3::Hasher::new(); h_put! { h, b"kiln2.speculative-train-dispatch.v1\0", SPECULATIVE_DISPATCH_SCHEMA.as_bytes(), b"\0", batch.batch_id.trim().as_bytes(), b"\0", batch.policy_digest.trim().as_bytes(), b"\0", route.as_str().as_bytes() };
        for item in &batch.items { h_put! { h, b"\x1e", item.change_id.trim().as_bytes(), b"|", item.repo.trim().as_bytes(), b"|", item.tier.as_str().as_bytes(), b"|", item.head_digest.trim().as_bytes() }; for u in &item.footprint_units { h_put! { h, b"\x1f", u.trim().as_bytes() }; } for p in &item.proof_receipts { h_put! { h, b"\x1d", p.receipt_id.trim().as_bytes(), b":", p.verifier.trim().as_bytes(), b":", p.digest.trim().as_bytes() }; } }
        for nc in &batch.non_claims { h_put! { h, b"\x1c", nc.trim().as_bytes() }; } crate::b3_done(&h)
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] pub enum QuarantineReason { EmptySpec, NoUncheckedTasks, NixBuildRequired, ExternalHostedRunnerRequired }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] pub enum ExecutabilityVerdict { Executable { unchecked_tasks: usize }, Quarantined(QuarantineReason) }
    #[must_use] pub fn evaluate_cairn_executability(tasks_md: &str, proposal_md: &str) -> ExecutabilityVerdict {
        if tasks_md.trim().is_empty() { return ExecutabilityVerdict::Quarantined(QuarantineReason::EmptySpec); }
        let unchecked_tasks = tasks_md.lines().filter(|l| l.trim_start().starts_with("- [ ]")).count();
        if unchecked_tasks == 0 { return ExecutabilityVerdict::Quarantined(QuarantineReason::NoUncheckedTasks); }
        let body = format!("{tasks_md}\n{proposal_md}").to_ascii_lowercase();
        if ["macos-15", "ubuntu-24.04", "both native runners", "hosted runner", "hosted package job", "github actions"].iter().any(|p| body.contains(p)) { ExecutabilityVerdict::Quarantined(QuarantineReason::ExternalHostedRunnerRequired) }
        else if body.contains("nix build") || body.contains("nix develop") || (body.contains("flake.nix") && body.contains("derivation")) { ExecutabilityVerdict::Quarantined(QuarantineReason::NixBuildRequired) }
        else { ExecutabilityVerdict::Executable { unchecked_tasks } }
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)] #[serde(rename_all = "snake_case")]
    pub enum CairnBudgetVerdict { SingleWorkerReady, SplitRecommended { suggested_slices: usize, reason: &'static str } }
    #[must_use]
    pub fn classify_cairn_budget(unchecked_tasks: usize, crate_count: usize, est_compile_secs: u64) -> CairnBudgetVerdict {
        if unchecked_tasks <= 10 && crate_count <= 6 && est_compile_secs <= 420 { return CairnBudgetVerdict::SingleWorkerReady; }
        let by_compile = usize::try_from(est_compile_secs.div_ceil(240)).unwrap_or(6);
        let suggested_slices = unchecked_tasks.div_ceil(4).max(crate_count.div_ceil(4)).max(by_compile).clamp(2, 6);
        let reason = if unchecked_tasks > 10 { "unchecked_tasks_exceeds_budget" } else if crate_count > 6 { "crate_count_exceeds_budget" } else { "est_compile_secs_exceeds_budget" };
        CairnBudgetVerdict::SplitRecommended { suggested_slices, reason }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn digest_wire(seed: &[u8]) -> String {
        Blake3Hex64::hash_bytes(seed).to_wire()
    }

    fn valid_item(id: &str, tier: RepoTier, units: &[&str]) -> SpeculativeTrainItem {
        SpeculativeTrainItem {
            change_id: id.to_owned(),
            repo: "OnixResearch/compiler-lab".to_owned(),
            tier,
            head_digest: digest_wire(format!("head-{id}").as_bytes()),
            footprint_units: units.iter().map(|u| (*u).to_owned()).collect(),
            proof_receipts: vec![ProofReceiptRef {
                receipt_id: format!("rcpt-{id}"),
                verifier: "octet-vein-gate".to_owned(),
                digest: digest_wire(format!("proof-{id}").as_bytes()),
            }],
        }
    }

    fn valid_batch(items: Vec<SpeculativeTrainItem>) -> SpeculativeTrainBatch {
        SpeculativeTrainBatch {
            batch_id: "batch-w39-01".to_owned(),
            policy_digest: digest_wire(b"policy-w39"),
            items,
            non_claims: vec![
                "speculative dispatch admission evaluates local proof metadata and TCB escalation; it does not prove remote host runtime health".to_owned(),
            ],
        }
    }

    #[test]
    fn valid_non_tcb_batch_admits_as_auto_merge_ready_with_deterministic_digest() -> TestResult {
        let policy = DispatchAdmissionPolicy::strict_default();
        let batch = valid_batch(vec![
            valid_item("chg-ui-1", RepoTier::Ui, &["crates/ui-shell"]),
            valid_item("chg-lab-2", RepoTier::LabApp, &["crates/compiler-pass"]),
        ]);
        let route = evaluate_speculative_dispatch(&batch, &policy);
        assert_eq!(route, DispatchRoute::AutoMergeReady);
        assert_eq!(route.as_str(), "auto_merge_ready");

        let d1 = speculative_dispatch_digest(&batch, &route);
        let d2 = speculative_dispatch_digest(&batch, &route);
        assert_eq!(d1, d2);
        assert!(!d1.is_repeated_byte_placeholder());

        let json = serde_json::to_string(&route)?;
        let decoded: DispatchRoute = serde_json::from_str(&json)?;
        assert_eq!(decoded, route);
        Ok(())
    }

    #[test]
    fn ban5_escalation_triggers_on_tcb_tier_or_tcb_footprint() {
        let policy = DispatchAdmissionPolicy::strict_default();

        // Escalate when any item belongs to a TCB repository tier (core-infra / kernel / factory).
        let tcb_tier_batch = valid_batch(vec![
            valid_item("chg-lab-ok", RepoTier::LabApp, &["crates/app"]),
            valid_item("chg-core-1", RepoTier::CoreInfra, &["crates/kiln-cli"]),
        ]);
        assert_eq!(
            evaluate_speculative_dispatch(&tcb_tier_batch, &policy),
            DispatchRoute::HumanBan5ApprovalRequired
        );

        // Escalate even on a non-TCB repo tier when footprint intersects constitutional TCB paths.
        let tcb_path_batch = valid_batch(vec![valid_item(
            "chg-sneaky-tcb",
            RepoTier::LabApp,
            &["crates/kiln-domain/src/ouroboros.rs"],
        )]);
        assert_eq!(
            evaluate_speculative_dispatch(&tcb_path_batch, &policy),
            DispatchRoute::HumanBan5ApprovalRequired
        );
        let tcb_prefix_batch = valid_batch(vec![valid_item(
            "chg-vermilion-tcb",
            RepoTier::Ui,
            &["verification/vermilion/Proof.lean"],
        )]);
        assert_eq!(
            evaluate_speculative_dispatch(&tcb_prefix_batch, &policy),
            DispatchRoute::HumanBan5ApprovalRequired
        );

        // Escalate when policy disables non-TCB auto-merge.
        let manual_policy = DispatchAdmissionPolicy {
            allow_auto_merge_non_tcb: false,
            ..policy
        };
        let non_tcb = valid_batch(vec![valid_item(
            "chg-ui-manual",
            RepoTier::Ui,
            &["crates/ui-view"],
        )]);
        assert_eq!(
            evaluate_speculative_dispatch(&non_tcb, &manual_policy),
            DispatchRoute::HumanBan5ApprovalRequired
        );
    }

    #[test]
    fn oversized_batch_and_invalid_policy_limit_are_rejected() {
        let policy = DispatchAdmissionPolicy::strict_default();
        let oversized_items: Vec<SpeculativeTrainItem> = (0..=MAX_SPECULATIVE_BATCH_SIZE)
            .map(|i| valid_item(&format!("chg-{i}"), RepoTier::LabApp, &["crates/app"]))
            .collect();
        let oversized = valid_batch(oversized_items);
        assert_eq!(
            evaluate_speculative_dispatch(&oversized, &policy),
            DispatchRoute::Rejected(DispatchRejectReason::BatchTooLarge {
                len: MAX_SPECULATIVE_BATCH_SIZE + 1,
                max: MAX_SPECULATIVE_BATCH_SIZE,
            })
        );

        let bad_policy = DispatchAdmissionPolicy {
            max_batch_size: MAX_SPECULATIVE_BATCH_SIZE + 1,
            ..policy
        };
        let single = valid_batch(vec![valid_item("chg-1", RepoTier::Ui, &["crates/ui"])]);
        assert_eq!(
            evaluate_speculative_dispatch(&single, &bad_policy),
            DispatchRoute::Rejected(DispatchRejectReason::InvalidPolicyLimit {
                requested: MAX_SPECULATIVE_BATCH_SIZE + 1,
                hard_max: MAX_SPECULATIVE_BATCH_SIZE,
            })
        );
    }

    #[test]
    fn placeholder_blake3_digests_are_rejected_across_batch_item_and_proof() {
        let policy = DispatchAdmissionPolicy::strict_default();
        let zero_placeholder = format!("b3:{}", "0".repeat(64));
        let repeated_a = format!("b3:{}", "a".repeat(64));

        let mut bad_policy_digest =
            valid_batch(vec![valid_item("chg-1", RepoTier::Ui, &["crates/ui"])]);
        bad_policy_digest.policy_digest = zero_placeholder.clone();
        assert_eq!(
            evaluate_speculative_dispatch(&bad_policy_digest, &policy),
            DispatchRoute::Rejected(DispatchRejectReason::InvalidOrPlaceholderDigest {
                field: "policy_digest".to_owned(),
            })
        );

        let mut bad_head = valid_item("chg-head", RepoTier::Ui, &["crates/ui"]);
        bad_head.head_digest = repeated_a;
        assert_eq!(
            evaluate_speculative_dispatch(&valid_batch(vec![bad_head]), &policy),
            DispatchRoute::Rejected(DispatchRejectReason::InvalidOrPlaceholderDigest {
                field: "items.chg-head.head_digest".to_owned(),
            })
        );

        let mut bad_proof = valid_item("chg-proof", RepoTier::Ui, &["crates/ui"]);
        bad_proof.proof_receipts = vec![ProofReceiptRef {
            receipt_id: "rcpt-bad".to_owned(),
            verifier: "octet".to_owned(),
            digest: zero_placeholder,
        }];
        assert_eq!(
            evaluate_speculative_dispatch(&valid_batch(vec![bad_proof]), &policy),
            DispatchRoute::Rejected(DispatchRejectReason::InvalidOrPlaceholderDigest {
                field: "items.chg-proof.proof.rcpt-bad".to_owned(),
            })
        );
    }

    #[test]
    fn missing_proof_receipts_and_policy_downgrades_fail_closed() {
        let policy = DispatchAdmissionPolicy::strict_default();
        let mut no_proof = valid_item("chg-noproof", RepoTier::LabApp, &["crates/app"]);
        no_proof.proof_receipts.clear();
        assert_eq!(
            evaluate_speculative_dispatch(&valid_batch(vec![no_proof.clone()]), &policy),
            DispatchRoute::Rejected(DispatchRejectReason::MissingProofReceipts {
                change_id: "chg-noproof".to_owned(),
                found: 0,
                required: 1,
            })
        );

        // Even if caller tries min_proofs_per_item = 0, non-empty proof receipts are mandatory.
        let zero_min_policy = DispatchAdmissionPolicy {
            min_proofs_per_item: 0,
            ..policy
        };
        assert_eq!(
            evaluate_speculative_dispatch(&valid_batch(vec![no_proof]), &zero_min_policy),
            DispatchRoute::Rejected(DispatchRejectReason::MissingProofReceipts {
                change_id: "chg-noproof".to_owned(),
                found: 0,
                required: 1,
            })
        );

        // Disabling Ban-5 TCB escalation must fail closed.
        let downgraded = DispatchAdmissionPolicy {
            require_ban5_for_tcb: false,
            ..policy
        };
        let valid = valid_batch(vec![valid_item("chg-ok", RepoTier::Ui, &["crates/ui"])]);
        assert_eq!(
            evaluate_speculative_dispatch(&valid, &downgraded),
            DispatchRoute::Rejected(DispatchRejectReason::Ban5EscalationDisabled)
        );

        // Whole-repo `.` scope and empty batch fail closed.
        let whole_repo = valid_batch(vec![valid_item("chg-dot", RepoTier::LabApp, &["."])]);
        assert_eq!(
            evaluate_speculative_dispatch(&whole_repo, &policy),
            DispatchRoute::Rejected(DispatchRejectReason::WholeRepoScopeForbidden {
                change_id: "chg-dot".to_owned(),
            })
        );
        assert_eq!(
            evaluate_speculative_dispatch(&valid_batch(Vec::new()), &policy),
            DispatchRoute::Rejected(DispatchRejectReason::EmptyBatch)
        );
    }

    #[test]
    fn cairn_executability_quarantines_poison_pills_and_hosted_runners() {
        // Real poison pill pattern: compiler-lab:fix-package-ci-selector (hosted runners + nix build).
        let compiler_lab_poison_tasks = "\
# Tasks
## Phase 1: Implementation
- [x] [serial] Replace the selector in the package job.
## Phase 2: Verification
- [ ] [serial] Run the package job on both native runners. Confirm that the job uses the Nix build exit status.
## Later verification
```sh
nix build .#compiler-lab --no-link --print-out-paths
```
The matrix holds `ubuntu-24.04` and `macos-15`. The hosted package job remains the acceptance check.
";
        let compiler_lab_poison_proposal = "\
# Build the exported package in CI
The pull request check reaches the derivation that `flake.nix` exports as `packages.<system>.compiler-lab`.
";
        assert_eq!(
            evaluate_cairn_executability(compiler_lab_poison_tasks, compiler_lab_poison_proposal),
            ExecutabilityVerdict::Quarantined(QuarantineReason::ExternalHostedRunnerRequired)
        );

        // Hosted-runner markers individually trigger ExternalHostedRunnerRequired.
        for marker in [
            "macos-15",
            "ubuntu-24.04",
            "both native runners",
            "hosted runner",
            "hosted package job",
            "GitHub Actions",
        ] {
            let tasks = format!("- [ ] Verify artifact on {marker}\n");
            assert_eq!(
                evaluate_cairn_executability(&tasks, ""),
                ExecutabilityVerdict::Quarantined(QuarantineReason::ExternalHostedRunnerRequired),
                "expected hosted-runner quarantine for marker `{marker}`"
            );
        }

        // Nix-only poison pills (without hosted runners) trigger NixBuildRequired.
        assert_eq!(
            evaluate_cairn_executability(
                "- [ ] Run `nix build .#compiler-lab --no-link` and confirm exit 0.\n",
                "Local verification only."
            ),
            ExecutabilityVerdict::Quarantined(QuarantineReason::NixBuildRequired)
        );
        assert_eq!(
            evaluate_cairn_executability(
                "- [ ] Enter `nix develop` shell and execute package check.\n",
                ""
            ),
            ExecutabilityVerdict::Quarantined(QuarantineReason::NixBuildRequired)
        );
        assert_eq!(
            evaluate_cairn_executability(
                "- [ ] Verify package output.\n",
                "Builds the derivation exported by `flake.nix`."
            ),
            ExecutabilityVerdict::Quarantined(QuarantineReason::NixBuildRequired)
        );
    }

    #[test]
    fn cairn_executability_admits_clean_rust_cairns_and_rejects_empty_or_completed() -> TestResult {
        // Clean Rust Cairns (security-lab / inference-lab) with 3 unchecked Rust tasks are executable.
        let security_lab_tasks = "\
# Tasks
## Phase 1 — Target Pinning
- [ ] [serial] Pin `source_repo`, `source_revision`, and `target_repo` on receipts.
- [ ] [serial] Add `arm:framed-exact-binding` adversarial cases.
## Phase 2 — Verification
- [ ] [serial] Pass `cargo test` and `cargo clippy --all-targets -- -D warnings`.
";
        assert_eq!(
            evaluate_cairn_executability(
                security_lab_tasks,
                "Extend security-lab adversarial suite in pure Rust."
            ),
            ExecutabilityVerdict::Executable { unchecked_tasks: 3 }
        );

        let inference_lab_tasks = "\
# Tasks
- [ ] Add `DualParityGate` and `KernelAssumptionManifest` in `src/decode_megakernels.rs`.
- [ ] Emit pinned `mneme.lab-run.v1` receipts from `src/deepseek_spark.rs`.
- [ ] Add regression tests and pass `cargo test` and `cargo clippy --all-targets -- -D warnings`.
";
        assert_eq!(
            evaluate_cairn_executability(
                inference_lab_tasks,
                "Add dual-parity gate and assumption audit in inference-lab."
            ),
            ExecutabilityVerdict::Executable { unchecked_tasks: 3 }
        );

        // Completed Cairn (all tasks checked) -> NoUncheckedTasks.
        let completed_tasks = "\
# Tasks
- [x] Implement parser.
- [x] Pass `cargo test`.
";
        assert_eq!(
            evaluate_cairn_executability(completed_tasks, "Completed pure Rust Cairn."),
            ExecutabilityVerdict::Quarantined(QuarantineReason::NoUncheckedTasks)
        );

        // Empty or whitespace-only spec -> EmptySpec.
        assert_eq!(
            evaluate_cairn_executability("", "Proposal without tasks."),
            ExecutabilityVerdict::Quarantined(QuarantineReason::EmptySpec)
        );
        assert_eq!(
            evaluate_cairn_executability("   \n\t  \n", ""),
            ExecutabilityVerdict::Quarantined(QuarantineReason::EmptySpec)
        );

        // Snake-case serde round-trip for ExecutabilityVerdict and QuarantineReason.
        let exec = ExecutabilityVerdict::Executable { unchecked_tasks: 3 };
        let exec_json = serde_json::to_string(&exec)?;
        assert_eq!(exec_json, r#"{"executable":{"unchecked_tasks":3}}"#);
        assert_eq!(
            serde_json::from_str::<ExecutabilityVerdict>(&exec_json)?,
            exec
        );

        let quar =
            ExecutabilityVerdict::Quarantined(QuarantineReason::ExternalHostedRunnerRequired);
        let quar_json = serde_json::to_string(&quar)?;
        assert_eq!(
            quar_json,
            r#"{"quarantined":"external_hosted_runner_required"}"#
        );
        assert_eq!(
            serde_json::from_str::<ExecutabilityVerdict>(&quar_json)?,
            quar
        );
        Ok(())
    }

    #[test]
    fn cairn_budget_verdict_enforces_thresholds_and_bounds_suggested_slices() -> TestResult {
        // Exact boundary and below stay SingleWorkerReady.
        assert_eq!(
            classify_cairn_budget(0, 1, 0),
            CairnBudgetVerdict::SingleWorkerReady
        );
        assert_eq!(
            classify_cairn_budget(10, 6, 420),
            CairnBudgetVerdict::SingleWorkerReady
        );

        // Exceeding unchecked_tasks (> 10) recommends splitting with bounded slices in 2..=6.
        assert_eq!(
            classify_cairn_budget(11, 2, 120),
            CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 3,
                reason: "unchecked_tasks_exceeds_budget",
            }
        );
        assert_eq!(
            classify_cairn_budget(100, 1, 60),
            CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 6,
                reason: "unchecked_tasks_exceeds_budget",
            }
        );

        // Exceeding crate_count (> 6) recommends splitting even with few tasks.
        assert_eq!(
            classify_cairn_budget(3, 7, 180),
            CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 2,
                reason: "crate_count_exceeds_budget",
            }
        );
        assert_eq!(
            classify_cairn_budget(2, 40, 180),
            CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 6,
                reason: "crate_count_exceeds_budget",
            }
        );

        // Exceeding est_compile_secs (> 420) recommends splitting with bounded slices in 2..=6.
        assert_eq!(
            classify_cairn_budget(4, 3, 421),
            CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 2,
                reason: "est_compile_secs_exceeds_budget",
            }
        );
        assert_eq!(
            classify_cairn_budget(4, 3, u64::MAX),
            CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 6,
                reason: "est_compile_secs_exceeds_budget",
            }
        );

        // Verify snake_case JSON serialization.
        let ready_json = serde_json::to_string(&CairnBudgetVerdict::SingleWorkerReady)?;
        assert_eq!(ready_json, r#""single_worker_ready""#);
        let split_json = serde_json::to_string(&classify_cairn_budget(12, 2, 120))?;
        assert_eq!(
            split_json,
            r#"{"split_recommended":{"suggested_slices":3,"reason":"unchecked_tasks_exceeds_budget"}}"#
        );
        Ok(())
    }
}
