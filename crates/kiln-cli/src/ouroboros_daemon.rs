//! Fail-closed autonomous Cairn-Ouroboros daemon cycle and review-inversion state machine.
// r[impl kiln2.domain_authority.cairn_autonomous_daemon_loop]
// r[impl kiln2.domain_authority.ouroboros_daemon_constitutional_brakes]
// r[impl kiln2.domain_authority.autonomous_non_tcb_lattice_landing]
// r[impl kiln2.domain_authority.durable_lattice_tcb_approval_gate]
use clap::Args;
use kiln_domain::{self as dom, Blake3Hex64, OuroborosDecision as Ov};
use serde::{Deserialize, Serialize};

use crate::commands as cmd;
use cmd::{
    CliError, OuroborosGateCommon, TcbApprovalArg, cli_args, consts, copy_enum, def_fns, dto,
    map_match, mcp_rows, mk,
};

consts! {
    pub OUROBOROS_DAEMON_CYCLE_SCHEMA: &str = "kiln2.ouroboros-daemon-cycle.v1",
    pub REVIEW_INVERSION_SCHEMA: &str = "kiln2.review-inversion-receipt.v1",
    TCB_ATTEST_WIRE: &str = "human_with_ban5_negative_deny",
}
cli_args! {
    OuroborosDaemonArgs { #[arg(long)] change_id: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] cairn_receipt: String, #[arg(long = "footprint")] footprint: Vec<String>, #[arg(long = "claim-unit")] claim_units: Vec<String>, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)] tcb_approval: TcbApprovalArg, #[arg(long)] merge_safety_passed: bool, #[arg(long)] contracts_verified: bool, #[arg(long)] bao_attestation_verified: bool, #[arg(long)] bao_attestation_digest: Option<String> }
    StaticGateArgs { #[arg(long)] nickel_contracts_passed: bool, #[arg(long)] octet_pure_core_passed: bool, #[arg(long)] vein_drift_passed: bool }
    PolicyGateArgs { #[arg(long)] deny_bans_passed: bool, #[arg(long)] mneme_strict_passed: bool }
    TcbApprovalBindingArgs { #[arg(long)] approval_id: Option<String>, #[arg(long)] approver: Option<String>, #[arg(long = "allowed-approver")] allowed_approvers: Vec<String>, #[arg(long)] tcb_diff_digest: Option<String>, #[arg(long)] approval_target_digest: Option<String> }
    ReviewInversionGateArgs { #[command(flatten)] daemon: OuroborosDaemonArgs, #[arg(long)] workflow_content_hash: String, #[command(flatten)] static_gates: StaticGateArgs, #[command(flatten)] policy_gates: PolicyGateArgs, #[command(flatten)] approval: TcbApprovalBindingArgs, #[arg(long = "non-claim")] non_claims: Vec<String> }
}
copy_enum! {
    pub ReviewInversionRoute { AutonomousNonTcbLand, HashBoundTcbApprovalGate, BlockedFailClosed }
}
macro_rules! tagged_enum { ($vis:vis $name:ident { $($body:tt)* }) => { #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(tag = "status", rename_all = "snake_case")] $vis enum $name { $($body)* } }; }
tagged_enum! {
    pub DaemonCycleOutcome { LandedReady, EscalatedTcbApprovalRequired { tcb_paths: Vec<String> }, CircuitOpenEscalation { prior_attempts: u32, max_attempts: u32 }, Rejected { reasons: Vec<String> } }
}
dto! {
    pub OuroborosDaemonCycleReceipt { pub schema: String, pub change_id: String, pub channel: String, pub claim_units: Vec<String>, pub claim_released: bool, pub bao_attestation_verified: bool, #[serde(skip_serializing_if = "Option::is_none")] pub bao_attestation_digest: Option<Blake3Hex64>, pub outcome: DaemonCycleOutcome, pub cairn_verdict: dom::CairnSelfBuildVerdict, pub land_argv: Vec<String>, pub cycle_digest: Blake3Hex64, pub non_claims: Vec<String> }
    pub StaticGateChecks { pub nickel_contracts_passed: bool, pub octet_pure_core_passed: bool, pub vein_drift_passed: bool }
    pub SupplyChainGateChecks { pub deny_bans_passed: bool, pub mneme_strict_passed: bool }
    pub VerificationGateBundle { pub static_gates: StaticGateChecks, pub supply_chain_gates: SupplyChainGateChecks, pub workflow_content_hash: Blake3Hex64 }
    pub LatticeTcbApprovalBinding { pub approval_id: String, pub approver: String, pub candidate_gen: Blake3Hex64, pub cairn_receipt_hash: Blake3Hex64, pub tcb_diff_digest: Blake3Hex64, pub workflow_content_hash: Blake3Hex64, pub tcb_paths: Vec<String>, pub attestation: dom::TcbApprovalAttestation, pub approval_target_digest: Blake3Hex64 }
    pub ReviewInversionReceipt { pub schema: String, pub change_id: String, pub channel: String, pub route: ReviewInversionRoute, pub human_review_required: bool, pub claim_units: Vec<String>, pub claim_released: bool, pub verification_gates: VerificationGateBundle, pub tcb_paths: Vec<String>, #[serde(skip_serializing_if = "Option::is_none")] pub expected_approval_target_digest: Option<Blake3Hex64>, #[serde(skip_serializing_if = "Option::is_none")] pub tcb_approval_binding: Option<LatticeTcbApprovalBinding>, pub outcome: DaemonCycleOutcome, pub daemon_cycle_digest: Blake3Hex64, pub cairn_verdict: dom::CairnSelfBuildVerdict, pub orchestration_action: Vec<String>, pub land_argv: Vec<String>, pub receipt_digest: Blake3Hex64, pub non_claims: Vec<String> }
}
impl OuroborosDaemonCycleReceipt {
    pub const fn admitted(&self) -> bool {
        matches!(self.outcome, DaemonCycleOutcome::LandedReady)
    }
}
impl ReviewInversionReceipt {
    pub const fn admitted(&self) -> bool {
        matches!(self.outcome, DaemonCycleOutcome::LandedReady)
    }
}
fn classify_outcome(v: &dom::CairnSelfBuildVerdict, extra: Vec<String>) -> DaemonCycleOutcome {
    use DaemonCycleOutcome as Out;
    if v.admitted && extra.is_empty() {
        return Out::LandedReady;
    }
    let (only_ov, mut rs) = (v.reasons.len() == 1 && extra.is_empty(), v.reasons.clone());
    map_match! { &v.ouroboros_verdict.decision => { Ov::CircuitOpenEscalation { prior_attempts, max_attempts } if only_ov => return mk! { Out::CircuitOpenEscalation { prior_attempts: *prior_attempts, max_attempts: *max_attempts } }, Ov::HumanApprovalRequired { tcb_paths } if only_ov => return mk! { Out::EscalatedTcbApprovalRequired { tcb_paths: tcb_paths.clone() } }, Ov::Rejected { reasons } => rs.extend(reasons.iter().cloned()), _ => {} } };
    rs.extend(extra);
    mk! { Out::Rejected { reasons: rs } }
}
fn compute_digest(r: &OuroborosDaemonCycleReceipt) -> Blake3Hex64 {
    let mut b = b"kiln2.ouroboros-daemon-cycle.v1\0".to_vec();
    let head = [
        r.change_id.as_bytes(),
        r.channel.as_bytes(),
        r.cairn_verdict.verdict_digest.as_bytes(),
    ];
    for p in head
        .into_iter()
        .chain(r.claim_units.iter().map(String::as_bytes))
    {
        b.extend_from_slice(p);
        b.push(0);
    }
    b.push(u8::from(r.bao_attestation_verified));
    if let Some(d) = &r.bao_attestation_digest {
        b.extend_from_slice(d.as_bytes());
    }
    let tag: &[u8] = map_match! { &r.outcome => { DaemonCycleOutcome::LandedReady => b"landed_ready", DaemonCycleOutcome::EscalatedTcbApprovalRequired { .. } => b"escalated_tcb", DaemonCycleOutcome::CircuitOpenEscalation { .. } => b"circuit_open", DaemonCycleOutcome::Rejected { .. } => b"rejected" } };
    b.extend_from_slice(tag);
    Blake3Hex64::hash_bytes(&b)
}
pub fn run_ouroboros_daemon_cycle(
    a: OuroborosDaemonArgs,
) -> Result<OuroborosDaemonCycleReceipt, CliError> {
    let raw = a.bao_attestation_digest.as_deref();
    let (bao_dig, fp) = (
        raw.map(cmd::parse_b3).transpose()?,
        cmd::b3(a.change_id.as_bytes()),
    );
    let cand = a
        .common
        .into_cand(fp, a.prior_attempts, cmd::map_tcb(a.tcb_approval))?;
    let auth = mk! { dom::CairnChangeAuthorization { change_id: a.change_id, cairn_receipt_hash: cmd::parse_b3(&a.cairn_receipt)?, declared_footprint: a.footprint, merge_safety_passed: a.merge_safety_passed, contracts_verified: a.contracts_verified } };
    let cairn_verdict = dom::evaluate_cairn_only_self_build(&cand, &auth)?;
    let mut claim_units = map_match! { a.claim_units.is_empty() => { true => auth.declared_footprint.clone(), false => a.claim_units } };
    claim_units.sort();
    claim_units.dedup();
    let (max, bao_ok) = (dom::MAX_CLAIMS_PER_HOLDER, a.bao_attestation_verified);
    let bad = claim_units.iter().any(|u| matches!(u.trim(), "" | "."));
    let extra = cmd::mcp_rows! { (claim_units.len() > max).then(|| format!("claim units > {max}")), bad.then(|| "whole-repo '.' or empty claim unit forbidden".into()), (!bao_ok).then(|| "Valence Ed25519 / 16 KiB Bao attestation not verified".into()) };
    let outcome = classify_outcome(&cairn_verdict, extra.into_iter().flatten().collect());
    let land_argv = map_match! { matches!(outcome, DaemonCycleOutcome::LandedReady) => { true => ["cairn", "land", &auth.change_id, "--today", "--execute"].map(str::to_owned).into(), false => vec![] } };
    let channel = cairn_verdict.ouroboros_verdict.channel_name.clone();
    let mut r = mk! { OuroborosDaemonCycleReceipt { schema: OUROBOROS_DAEMON_CYCLE_SCHEMA.into(), change_id: auth.change_id, channel, claim_units, claim_released: true, bao_attestation_verified: bao_ok, bao_attestation_digest: bao_dig, outcome, cairn_verdict, land_argv, cycle_digest: fp, non_claims: vec!["autonomous daemon receipt verifies constitutional and Cairn gates only, not remote runtime health".into(), "offline cycle evaluation does not execute cairn land or substitute for live multi-host Rising-Tide runs".into()] } };
    r.cycle_digest = compute_digest(&r);
    Ok(r)
}
cmd::aliases! { TcbEvalOut = (ReviewInversionRoute, DaemonCycleOutcome, Option<LatticeTcbApprovalBinding>, Vec<String>, Vec<String>) }
def_fns! {
    struct TcbEvalCtx<'a> { cid: &'a str, candidate_gen: Blake3Hex64, cairn_receipt_hash: Blake3Hex64, workflow_content_hash: Blake3Hex64, tcb_paths: &'a [String], attestation: dom::TcbApprovalAttestation, diff_digest: Option<Blake3Hex64>, provided_target: Option<Blake3Hex64>, expected_target: Option<Blake3Hex64>, land_argv: &'a [String] }
    fn opt_b3(raw: Option<&str>) -> Result<Option<Blake3Hex64>, dom::CapabilityError> { raw.map(cmd::parse_b3).transpose() }
    fn clean_opt(v: Option<&str>) -> Option<&str> { v.map(str::trim).filter(|s| !s.is_empty() && !crate::mcp::has_secret(s)) }
    fn own_vec(xs: &[&str]) -> Vec<String> { xs.iter().copied().map(str::to_owned).collect() }
    fn rej(code: &str) -> TcbEvalOut { (ReviewInversionRoute::BlockedFailClosed, mk! { DaemonCycleOutcome::Rejected { reasons: vec![code.into()] } }, None, vec![], vec![]) }
    fn tcb_req_act(cid: &str, exp: Option<Blake3Hex64>) -> Vec<String> { let mut a = own_vec(&["lattice", "approvals", "request", "--change-id", cid, "--attestation", TCB_ATTEST_WIRE]); if let Some(d) = exp { a.extend(["--target-digest".into(), d.to_wire()]); } a }
    fn sorted_tcb_paths(changed: &[String]) -> Vec<String> { let mut p: Vec<String> = changed.iter().filter(|x| dom::is_constitutional_tcb_path(x)).cloned().collect(); p.sort(); p.dedup(); p }
    fn compute_review_digest(r: &ReviewInversionReceipt) -> Blake3Hex64 { let p = serde_json::json!([REVIEW_INVERSION_SCHEMA, r.change_id, r.channel, r.route, r.human_review_required, r.verification_gates, r.tcb_paths, r.expected_approval_target_digest, r.tcb_approval_binding, r.outcome, r.daemon_cycle_digest, r.orchestration_action, r.land_argv, r.non_claims]); cmd::b3(&serde_json::to_vec(&p).unwrap_or_default()) }
    pub fn compute_tcb_approval_target_digest(cand: Blake3Hex64, rcpt: Blake3Hex64, diff: Blake3Hex64, wf: Blake3Hex64, tcb_paths: &[String]) -> Blake3Hex64 { let mut b = b"kiln2.tcb-approval-target.v1\0".to_vec(); for p in [cand.as_bytes().as_slice(), rcpt.as_bytes().as_slice(), diff.as_bytes().as_slice(), wf.as_bytes().as_slice()] { b.extend_from_slice(p); b.push(0); } let mut s: Vec<&str> = tcb_paths.iter().map(String::as_str).collect(); s.sort_unstable(); s.dedup(); for p in s { b.extend_from_slice(p.as_bytes()); b.push(0); } Blake3Hex64::hash_bytes(&b) }
    fn collect_gate_failures(g: &VerificationGateBundle, raw_nc: Vec<String>) -> (Vec<String>, Vec<String>) { let (s, p) = (&g.static_gates, &g.supply_chain_gates); let checks = mcp_rows! { (s.nickel_contracts_passed, "nickel_contracts_failed"), (s.octet_pure_core_passed, "octet_pure_core_failed"), (s.vein_drift_passed, "vein_drift_failed"), (p.deny_bans_passed, "cargo_deny_bans_failed"), (p.mneme_strict_passed, "mneme_strict_failed") }; let mut rs: Vec<String> = checks.into_iter().filter(|(ok, _)| !ok).map(|(_, c)| c.into()).collect(); let (has_sec, blank) = (raw_nc.iter().any(|x| crate::mcp::has_secret(x)), raw_nc.is_empty() || raw_nc.iter().any(|x| x.trim().is_empty())); let non_claims = map_match! { has_sec || blank => { true => { rs.push(if has_sec { "secret_screen_violation" } else { "non_claims_missing_or_blank" }.into()); vec!["review-inversion gate failed closed; caller non_claims were missing or redacted".into()] }, false => raw_nc } }; (rs, non_claims) }
    fn eval_tcb_gate(c: &TcbEvalCtx<'_>, ap: &TcbApprovalBindingArgs) -> TcbEvalOut { use {DaemonCycleOutcome as Out, ReviewInversionRoute as Rt}; let sec = ap.approval_id.as_deref().is_some_and(crate::mcp::has_secret) || ap.approver.as_deref().is_some_and(crate::mcp::has_secret) || ap.allowed_approvers.iter().any(|x| crate::mcp::has_secret(x)); if sec { return rej("secret_screen_violation"); } let esc = || (Rt::HashBoundTcbApprovalGate, mk! { Out::EscalatedTcbApprovalRequired { tcb_paths: c.tcb_paths.to_vec() } }, None, tcb_req_act(c.cid, c.expected_target), vec![]); if !c.attestation.satisfies_tcb_freeze() { return esc(); } let (Some(id), Some(op), Some(diff_d), Some(got), Some(exp)) = (clean_opt(ap.approval_id.as_deref()), clean_opt(ap.approver.as_deref()), c.diff_digest, c.provided_target, c.expected_target) else { return esc(); }; if !ap.allowed_approvers.is_empty() && !ap.allowed_approvers.iter().any(|x| x.trim() == op) { return rej("tcb_approver_not_authorized"); } else if got != exp { return rej("tcb_approval_target_digest_mismatch"); } let binding = mk! { LatticeTcbApprovalBinding { approval_id: id.into(), approver: op.into(), candidate_gen: c.candidate_gen, cairn_receipt_hash: c.cairn_receipt_hash, tcb_diff_digest: diff_d, workflow_content_hash: c.workflow_content_hash, tcb_paths: c.tcb_paths.to_vec(), attestation: c.attestation, approval_target_digest: got } }; let tw = got.to_wire(); let act = own_vec(&["lattice", "orchestration", "approve", "--approval-id", id, "--approver", op, "--target-digest", &tw, "--attestation", TCB_ATTEST_WIRE]); (Rt::HashBoundTcbApprovalGate, Out::LandedReady, Some(binding), act, c.land_argv.to_vec()) }
}
pub fn run_review_inversion_gate(
    a: ReviewInversionGateArgs,
) -> Result<ReviewInversionReceipt, CliError> {
    use {DaemonCycleOutcome as Out, ReviewInversionRoute as Rt};
    let (workflow_content_hash, diff_digest, provided_target) = (
        cmd::parse_b3(&a.workflow_content_hash)?,
        opt_b3(a.approval.tcb_diff_digest.as_deref())?,
        opt_b3(a.approval.approval_target_digest.as_deref())?,
    );
    let (cairn_receipt_hash, candidate_gen, attestation) = (
        cmd::parse_b3(&a.daemon.cairn_receipt)?,
        cmd::parse_b3(&a.daemon.common.candidate_gen)?,
        cmd::map_tcb(a.daemon.tcb_approval),
    );
    let tcb_paths = sorted_tcb_paths(&a.daemon.common.changed);
    let daemon = run_ouroboros_daemon_cycle(a.daemon)?;
    let verification_gates = mk! { VerificationGateBundle { static_gates: mk! { StaticGateChecks { nickel_contracts_passed: a.static_gates.nickel_contracts_passed, octet_pure_core_passed: a.static_gates.octet_pure_core_passed, vein_drift_passed: a.static_gates.vein_drift_passed } }, supply_chain_gates: mk! { SupplyChainGateChecks { deny_bans_passed: a.policy_gates.deny_bans_passed, mneme_strict_passed: a.policy_gates.mneme_strict_passed } }, workflow_content_hash } };
    let (gate_failures, non_claims) = collect_gate_failures(&verification_gates, a.non_claims);
    let human_review_required = !tcb_paths.is_empty();
    let expected_approval_target_digest = human_review_required
        .then_some(diff_digest)
        .flatten()
        .map(|d| {
            compute_tcb_approval_target_digest(
                candidate_gen,
                cairn_receipt_hash,
                d,
                workflow_content_hash,
                &tcb_paths,
            )
        });
    let blocked = !gate_failures.is_empty()
        || matches!(
            daemon.outcome,
            Out::Rejected { .. } | Out::CircuitOpenEscalation { .. }
        );
    let (route, outcome, tcb_approval_binding, orchestration_action, land_argv) = if blocked {
        let out = map_match! { (&daemon.outcome, gate_failures.is_empty()) => { (Out::CircuitOpenEscalation { .. }, true) => daemon.outcome.clone(), (Out::Rejected { reasons }, _) => { let mut rs = reasons.clone(); rs.extend(gate_failures); mk! { Out::Rejected { reasons: rs } } }, _ => mk! { Out::Rejected { reasons: gate_failures } } } };
        (Rt::BlockedFailClosed, out, None, vec![], vec![])
    } else if !human_review_required {
        let wf = workflow_content_hash.to_wire();
        let act = own_vec(
            &mcp_rows! { "lattice", "orchestration", "land", "--change-id", &daemon.change_id, "--channel", &daemon.channel, "--workflow-hash", &wf },
        );
        (
            Rt::AutonomousNonTcbLand,
            Out::LandedReady,
            None,
            act,
            daemon.land_argv,
        )
    } else {
        let ctx = mk! { TcbEvalCtx { cid: &daemon.change_id, candidate_gen, cairn_receipt_hash, workflow_content_hash, tcb_paths: &tcb_paths, attestation, diff_digest, provided_target, expected_target: expected_approval_target_digest, land_argv: &daemon.land_argv } };
        eval_tcb_gate(&ctx, &a.approval)
    };
    let mut rcpt = mk! { ReviewInversionReceipt { schema: REVIEW_INVERSION_SCHEMA.into(), change_id: daemon.change_id, channel: daemon.channel, route, human_review_required, claim_units: daemon.claim_units, claim_released: true, verification_gates, tcb_paths, expected_approval_target_digest, tcb_approval_binding, outcome, daemon_cycle_digest: daemon.cycle_digest, cairn_verdict: daemon.cairn_verdict, orchestration_action, land_argv, receipt_digest: workflow_content_hash, non_claims } };
    rcpt.receipt_digest = compute_review_digest(&rcpt);
    Ok(rcpt)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::{Blake3Hex64, MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn clean_daemon_args() -> OuroborosDaemonArgs {
        OuroborosDaemonArgs {
            change_id: "fix-views".to_owned(),
            common: OuroborosGateCommon {
                channel: "ouroboros/cairn-fix-views".to_owned(),
                trusted_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-1").to_wire(),
                candidate_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-2").to_wire(),
                changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
                differential_parity_passed: true,
                rising_tide_promoted: true,
            },
            cairn_receipt: Blake3Hex64::hash_bytes(b"cairn-receipt-1").to_wire(),
            footprint: vec!["crates/kiln-projections/".to_owned()],
            claim_units: vec!["crates/kiln-projections".to_owned()],
            prior_attempts: 0,
            tcb_approval: TcbApprovalArg::None,
            merge_safety_passed: true,
            contracts_verified: true,
            bao_attestation_verified: true,
            bao_attestation_digest: Some(Blake3Hex64::hash_bytes(b"valence-bao-att-1").to_wire()),
        }
    }

    #[test]
    fn daemon_cycle_admits_clean_non_tcb_change_deterministically() -> TestResult {
        let first = run_ouroboros_daemon_cycle(clean_daemon_args())?;
        let second = run_ouroboros_daemon_cycle(clean_daemon_args())?;
        assert_eq!(first, second);
        assert!(first.admitted());
        assert_eq!(first.outcome, DaemonCycleOutcome::LandedReady);
        assert!(first.claim_released);
        assert!(!first.non_claims.is_empty());
        Ok(())
    }

    #[test]
    fn negative_deny_channel_circuit_footprint_and_tcb_fail_closed() -> TestResult {
        let mut on_main = clean_daemon_args();
        on_main.common.channel = "main".to_owned();
        assert!(!run_ouroboros_daemon_cycle(on_main)?.admitted());

        let mut circuit = clean_daemon_args();
        circuit.prior_attempts = MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT;
        assert_eq!(
            run_ouroboros_daemon_cycle(circuit)?.outcome,
            DaemonCycleOutcome::CircuitOpenEscalation {
                prior_attempts: 2,
                max_attempts: 2,
            }
        );

        let mut tcb = clean_daemon_args();
        tcb.common.changed = vec!["deny.toml".to_owned()];
        tcb.footprint = vec!["deny.toml".to_owned()];
        tcb.claim_units = vec!["deny.toml".to_owned()];
        assert_eq!(
            run_ouroboros_daemon_cycle(tcb.clone())?.outcome,
            DaemonCycleOutcome::EscalatedTcbApprovalRequired {
                tcb_paths: vec!["deny.toml".to_owned()],
            }
        );

        tcb.tcb_approval = TcbApprovalArg::HumanWithBan5;
        assert!(run_ouroboros_daemon_cycle(tcb)?.admitted());
        Ok(())
    }

    fn clean_review_args() -> ReviewInversionGateArgs {
        ReviewInversionGateArgs {
            daemon: clean_daemon_args(),
            workflow_content_hash: Blake3Hex64::hash_bytes(b"kiln2-cairn-self-build-wf").to_wire(),
            static_gates: StaticGateArgs {
                nickel_contracts_passed: true,
                octet_pure_core_passed: true,
                vein_drift_passed: true,
            },
            policy_gates: PolicyGateArgs {
                deny_bans_passed: true,
                mneme_strict_passed: true,
            },
            approval: TcbApprovalBindingArgs::default(),
            non_claims: vec![
                "review-inversion gate verifies deterministic static/domain gates, not remote host runtime health".to_owned(),
            ],
        }
    }

    fn bound_tcb_review_args(
        path: &str,
        footprint: &str,
    ) -> Result<ReviewInversionGateArgs, CliError> {
        let mut a = clean_review_args();
        a.daemon.common.changed = vec![path.to_owned()];
        a.daemon.footprint = vec![footprint.to_owned()];
        a.daemon.claim_units = vec![footprint.trim_end_matches('/').to_owned()];
        let diff = Blake3Hex64::hash_bytes(b"tcb-audited-diff-v1");
        let cand = cmd::parse_b3(&a.daemon.common.candidate_gen)?;
        let rcpt = cmd::parse_b3(&a.daemon.cairn_receipt)?;
        let wf = cmd::parse_b3(&a.workflow_content_hash)?;
        let target = compute_tcb_approval_target_digest(cand, rcpt, diff, wf, &[path.to_owned()]);
        a.daemon.tcb_approval = TcbApprovalArg::HumanWithBan5;
        a.approval = TcbApprovalBindingArgs {
            approval_id: Some("lattice-appr-tcb-42".to_owned()),
            approver: Some("brittonr".to_owned()),
            allowed_approvers: vec!["brittonr".to_owned()],
            tcb_diff_digest: Some(diff.to_wire()),
            approval_target_digest: Some(target.to_wire()),
        };
        Ok(a)
    }

    #[test]
    fn review_inversion_admits_non_tcb_cairn_deterministically_without_human_review() -> TestResult
    {
        let first = run_review_inversion_gate(clean_review_args())?;
        let second = run_review_inversion_gate(clean_review_args())?;
        assert_eq!(first, second);
        assert_eq!(first.schema, REVIEW_INVERSION_SCHEMA);
        assert!(first.admitted());
        assert_eq!(first.route, ReviewInversionRoute::AutonomousNonTcbLand);
        assert!(!first.human_review_required);
        assert!(first.claim_released);
        assert!(first.tcb_paths.is_empty());
        assert!(first.tcb_approval_binding.is_none());
        assert_eq!(
            first.orchestration_action.get(0..3),
            Some(
                [
                    "lattice".to_owned(),
                    "orchestration".to_owned(),
                    "land".to_owned()
                ]
                .as_slice()
            )
        );
        assert_eq!(
            first.land_argv,
            vec!["cairn", "land", "fix-views", "--today", "--execute"]
        );
        assert!(!first.non_claims.is_empty());
        Ok(())
    }

    #[test]
    fn negative_deny_non_tcb_review_inversion_fails_closed_on_any_gate_or_digest_failure()
    -> TestResult {
        type GateMutation = (&'static str, fn(&mut ReviewInversionGateArgs));
        let gate_mutations: [GateMutation; 8] = [
            ("nickel_contracts_failed", |a| {
                a.static_gates.nickel_contracts_passed = false;
            }),
            ("octet_pure_core_failed", |a| {
                a.static_gates.octet_pure_core_passed = false;
            }),
            ("vein_drift_failed", |a| {
                a.static_gates.vein_drift_passed = false;
            }),
            ("cargo_deny_bans_failed", |a| {
                a.policy_gates.deny_bans_passed = false;
            }),
            ("mneme_strict_failed", |a| {
                a.policy_gates.mneme_strict_passed = false;
            }),
            ("non_claims_missing_or_blank", |a| a.non_claims.clear()),
            ("secret_screen_violation", |a| {
                a.non_claims = vec!["ghp_1234567890abcdef1234567890abcdef1234".to_owned()];
            }),
            ("previous-generation", |a| {
                a.daemon.common.candidate_gen = a.daemon.common.trusted_gen.clone();
            }),
        ];
        for (needle, mutate) in gate_mutations {
            let mut args = clean_review_args();
            mutate(&mut args);
            let rcpt = run_review_inversion_gate(args)?;
            assert!(!rcpt.admitted(), "expected fail-closed for {needle}");
            assert!(
                rcpt.land_argv.is_empty(),
                "must not emit land_argv for {needle}"
            );
            assert!(rcpt.orchestration_action.is_empty());
            assert!(rcpt.claim_released);
            assert!(!rcpt.non_claims.is_empty());
            assert!(
                !format!("{rcpt:?}").contains("ghp_1234567890abcdef1234567890abcdef1234"),
                "must never echo secret"
            );
            assert!(matches!(rcpt.outcome, DaemonCycleOutcome::Rejected { .. }));
        }

        let mut oos = clean_review_args();
        oos.daemon
            .common
            .changed
            .push("crates/kiln-cli/src/main.rs".to_owned());
        let oos_rcpt = run_review_inversion_gate(oos)?;
        assert!(!oos_rcpt.admitted());
        assert!(oos_rcpt.land_argv.is_empty());

        let mut circuit = clean_review_args();
        circuit.daemon.prior_attempts = MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT;
        let circ_rcpt = run_review_inversion_gate(circuit)?;
        assert!(!circ_rcpt.admitted());
        assert!(circ_rcpt.land_argv.is_empty());
        assert_eq!(
            circ_rcpt.outcome,
            DaemonCycleOutcome::CircuitOpenEscalation {
                prior_attempts: 2,
                max_attempts: 2,
            }
        );

        let mut bad_wf = clean_review_args();
        bad_wf.workflow_content_hash = format!("b3:{}", "a".repeat(64));
        assert!(matches!(
            run_review_inversion_gate(bad_wf),
            Err(CliError::Capability(_))
        ));
        Ok(())
    }

    #[test]
    fn review_inversion_tcb_cairn_admits_with_matching_hash_bound_human_with_ban5() -> TestResult {
        let cases = [
            ("deny.toml", "deny.toml"),
            ("crates/kiln-domain/src/ouroboros.rs", "crates/kiln-domain/"),
            ("verification/vermilion/proof.rs", "verification/vermilion/"),
            (
                "checks/octet-anti-theater/rule.rs",
                "checks/octet-anti-theater/",
            ),
            (
                "crates/kiln-conformance/tests/repo_invariants.rs",
                "crates/kiln-conformance/",
            ),
        ];
        for (path, fp) in cases {
            let rcpt = run_review_inversion_gate(bound_tcb_review_args(path, fp)?)?;
            assert!(
                rcpt.admitted(),
                "expected hash-bound TCB admission for {path}"
            );
            assert_eq!(rcpt.route, ReviewInversionRoute::HashBoundTcbApprovalGate);
            assert!(rcpt.human_review_required);
            assert!(rcpt.claim_released);
            assert_eq!(rcpt.tcb_paths, vec![path.to_owned()]);
            let binding = rcpt
                .tcb_approval_binding
                .as_ref()
                .ok_or("missing TCB binding")?;
            assert_eq!(binding.approver, "brittonr");
            assert_eq!(
                binding.attestation,
                dom::TcbApprovalAttestation::HumanWithBan5NegativeDeny
            );
            assert_eq!(
                rcpt.orchestration_action.get(0..3),
                Some(
                    [
                        "lattice".to_owned(),
                        "orchestration".to_owned(),
                        "approve".to_owned()
                    ]
                    .as_slice()
                )
            );
            assert_eq!(
                rcpt.land_argv,
                vec!["cairn", "land", "fix-views", "--today", "--execute"]
            );
            assert!(!rcpt.non_claims.is_empty());
        }

        let d = Blake3Hex64::hash_bytes(b"order-check");
        let t1 = compute_tcb_approval_target_digest(
            d,
            d,
            d,
            d,
            &["deny.toml".to_owned(), "aspen.ncl".to_owned()],
        );
        let t2 = compute_tcb_approval_target_digest(
            d,
            d,
            d,
            d,
            &[
                "aspen.ncl".to_owned(),
                "deny.toml".to_owned(),
                "deny.toml".to_owned(),
            ],
        );
        assert_eq!(t1, t2);
        Ok(())
    }

    #[test]
    fn negative_deny_ban5_tcb_gate_rejects_unapproved_human_only_missing_stale_and_placeholder()
    -> TestResult {
        for bad_att in [TcbApprovalArg::None, TcbApprovalArg::HumanOnly] {
            let mut a = bound_tcb_review_args("deny.toml", "deny.toml")?;
            a.daemon.tcb_approval = bad_att;
            let rcpt = run_review_inversion_gate(a)?;
            assert!(!rcpt.admitted());
            assert!(rcpt.land_argv.is_empty());
            assert!(rcpt.tcb_approval_binding.is_none());
            assert!(rcpt.claim_released);
            assert!(!rcpt.non_claims.is_empty());
            assert_eq!(
                rcpt.outcome,
                DaemonCycleOutcome::EscalatedTcbApprovalRequired {
                    tcb_paths: vec!["deny.toml".to_owned()],
                }
            );
            assert_eq!(
                rcpt.orchestration_action.get(0..3),
                Some(
                    [
                        "lattice".to_owned(),
                        "approvals".to_owned(),
                        "request".to_owned()
                    ]
                    .as_slice()
                )
            );
        }

        let missing_cases: [fn(&mut ReviewInversionGateArgs); 4] = [
            |a| a.approval.approval_id = None,
            |a| a.approval.approver = None,
            |a| a.approval.tcb_diff_digest = None,
            |a| a.approval.approval_target_digest = None,
        ];
        for mutate in missing_cases {
            let mut a = bound_tcb_review_args("deny.toml", "deny.toml")?;
            mutate(&mut a);
            let rcpt = run_review_inversion_gate(a)?;
            assert!(!rcpt.admitted());
            assert!(rcpt.land_argv.is_empty());
            assert!(rcpt.tcb_approval_binding.is_none());
            assert!(matches!(
                rcpt.outcome,
                DaemonCycleOutcome::EscalatedTcbApprovalRequired { .. }
            ));
        }

        let mut stale = bound_tcb_review_args("deny.toml", "deny.toml")?;
        stale.approval.tcb_diff_digest =
            Some(Blake3Hex64::hash_bytes(b"rebasing-edited-diff").to_wire());
        let stale_rcpt = run_review_inversion_gate(stale)?;
        assert!(!stale_rcpt.admitted());
        assert!(stale_rcpt.land_argv.is_empty());
        assert!(stale_rcpt.tcb_approval_binding.is_none());
        assert_eq!(
            stale_rcpt.outcome,
            DaemonCycleOutcome::Rejected {
                reasons: vec!["tcb_approval_target_digest_mismatch".to_owned()],
            }
        );

        let mut unauth = bound_tcb_review_args("deny.toml", "deny.toml")?;
        unauth.approval.approver = Some("untrusted-op".to_owned());
        let unauth_rcpt = run_review_inversion_gate(unauth)?;
        assert!(!unauth_rcpt.admitted());
        assert!(unauth_rcpt.land_argv.is_empty());
        assert_eq!(
            unauth_rcpt.outcome,
            DaemonCycleOutcome::Rejected {
                reasons: vec!["tcb_approver_not_authorized".to_owned()],
            }
        );

        let mut ph_target = bound_tcb_review_args("deny.toml", "deny.toml")?;
        ph_target.approval.approval_target_digest = Some(format!("b3:{}", "e".repeat(64)));
        assert!(matches!(
            run_review_inversion_gate(ph_target),
            Err(CliError::Capability(_))
        ));

        let mut ph_diff = bound_tcb_review_args("deny.toml", "deny.toml")?;
        ph_diff.approval.tcb_diff_digest = Some(format!("b3:{}", "0".repeat(64)));
        assert!(matches!(
            run_review_inversion_gate(ph_diff),
            Err(CliError::Capability(_))
        ));

        let mut sec_id = bound_tcb_review_args("deny.toml", "deny.toml")?;
        sec_id.approval.approval_id = Some("ghp_1234567890abcdef1234567890abcdef1234".to_owned());
        let sec_rcpt = run_review_inversion_gate(sec_id)?;
        assert!(!sec_rcpt.admitted());
        assert!(sec_rcpt.land_argv.is_empty());
        assert_eq!(
            sec_rcpt.outcome,
            DaemonCycleOutcome::Rejected {
                reasons: vec!["secret_screen_violation".to_owned()],
            }
        );
        Ok(())
    }
}
