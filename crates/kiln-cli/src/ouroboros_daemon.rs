//! Fail-closed autonomous Cairn-Ouroboros daemon cycle state machine (`kiln2 ouroboros-daemon`).
// r[impl kiln2.domain_authority.cairn_autonomous_daemon_loop]
// r[impl kiln2.domain_authority.ouroboros_daemon_constitutional_brakes]
use clap::Args;
use kiln_domain::{self as dom, Blake3Hex64, OuroborosDecision as Ov};
use serde::{Deserialize, Serialize};

use crate::commands as cmd;
use cmd::{CliError, OuroborosGateCommon, TcbApprovalArg, cli_args, dto, mk};

pub const OUROBOROS_DAEMON_CYCLE_SCHEMA: &str = "kiln2.ouroboros-daemon-cycle.v1";
cli_args! {
    OuroborosDaemonArgs { #[arg(long)] change_id: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] cairn_receipt: String, #[arg(long = "footprint")] footprint: Vec<String>, #[arg(long = "claim-unit")] claim_units: Vec<String>, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)] tcb_approval: TcbApprovalArg, #[arg(long)] merge_safety_passed: bool, #[arg(long)] contracts_verified: bool, #[arg(long)] bao_attestation_verified: bool, #[arg(long)] bao_attestation_digest: Option<String> }
}
macro_rules! tagged_enum {
    ($vis:vis $name:ident { $($body:tt)* }) => { #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(tag = "status", rename_all = "snake_case")] $vis enum $name { $($body)* } };
}
tagged_enum! {
    pub DaemonCycleOutcome { LandedReady, EscalatedTcbApprovalRequired { tcb_paths: Vec<String> }, CircuitOpenEscalation { prior_attempts: u32, max_attempts: u32 }, Rejected { reasons: Vec<String> } }
}
dto! {
    pub OuroborosDaemonCycleReceipt { pub schema: String, pub change_id: String, pub channel: String, pub claim_units: Vec<String>, pub claim_released: bool, pub bao_attestation_verified: bool, #[serde(skip_serializing_if = "Option::is_none")] pub bao_attestation_digest: Option<Blake3Hex64>, pub outcome: DaemonCycleOutcome, pub cairn_verdict: dom::CairnSelfBuildVerdict, pub land_argv: Vec<String>, pub cycle_digest: Blake3Hex64, pub non_claims: Vec<String> }
}
impl OuroborosDaemonCycleReceipt {
    pub const fn admitted(&self) -> bool {
        matches!(self.outcome, DaemonCycleOutcome::LandedReady)
    }
}
fn classify_outcome(v: &dom::CairnSelfBuildVerdict, extra: Vec<String>) -> DaemonCycleOutcome {
    use DaemonCycleOutcome as Out;
    if v.admitted && extra.is_empty() {
        return Out::LandedReady;
    }
    let only_ov = v.reasons.len() == 1 && extra.is_empty();
    let mut rs = v.reasons.clone();
    match &v.ouroboros_verdict.decision {
        Ov::CircuitOpenEscalation {
            prior_attempts,
            max_attempts,
        } if only_ov => {
            return mk! { Out::CircuitOpenEscalation { prior_attempts: *prior_attempts, max_attempts: *max_attempts } };
        }
        Ov::HumanApprovalRequired { tcb_paths } if only_ov => {
            return mk! { Out::EscalatedTcbApprovalRequired { tcb_paths: tcb_paths.clone() } };
        }
        Ov::Rejected { reasons } => rs.extend(reasons.iter().cloned()),
        _ => {}
    }
    rs.extend(extra);
    mk! { Out::Rejected { reasons: rs } }
}
fn compute_digest(r: &OuroborosDaemonCycleReceipt) -> Blake3Hex64 {
    use DaemonCycleOutcome as Out;
    let mut b = b"kiln2.ouroboros-daemon-cycle.v1\0".to_vec();
    let vd = r.cairn_verdict.verdict_digest.as_bytes();
    let head = [r.change_id.as_bytes(), r.channel.as_bytes(), vd];
    let us = r.claim_units.iter().map(String::as_bytes);
    for p in head.into_iter().chain(us) {
        b.extend_from_slice(p);
        b.push(0);
    }
    b.push(u8::from(r.bao_attestation_verified));
    if let Some(d) = &r.bao_attestation_digest {
        b.extend_from_slice(d.as_bytes());
    }
    let tag: &[u8] = match &r.outcome {
        Out::LandedReady => b"landed_ready",
        Out::EscalatedTcbApprovalRequired { .. } => b"escalated_tcb",
        Out::CircuitOpenEscalation { .. } => b"circuit_open",
        Out::Rejected { .. } => b"rejected",
    };
    b.extend_from_slice(tag);
    Blake3Hex64::hash_bytes(&b)
}
pub fn run_ouroboros_daemon_cycle(
    a: OuroborosDaemonArgs,
) -> Result<OuroborosDaemonCycleReceipt, CliError> {
    let raw_dig = a.bao_attestation_digest.as_deref();
    let bao_dig = raw_dig.map(cmd::parse_b3).transpose()?;
    let fp = cmd::b3(a.change_id.as_bytes());
    let att = cmd::map_tcb(a.tcb_approval);
    let cand = a.common.into_cand(fp, a.prior_attempts, att)?;
    let auth = mk! { dom::CairnChangeAuthorization { change_id: a.change_id, cairn_receipt_hash: cmd::parse_b3(&a.cairn_receipt)?, declared_footprint: a.footprint, merge_safety_passed: a.merge_safety_passed, contracts_verified: a.contracts_verified } };
    let cairn_verdict = dom::evaluate_cairn_only_self_build(&cand, &auth)?;
    let mut claim_units = if a.claim_units.is_empty() {
        auth.declared_footprint.clone()
    } else {
        a.claim_units
    };
    claim_units.sort();
    claim_units.dedup();
    let max = dom::MAX_CLAIMS_PER_HOLDER;
    let bad = claim_units.iter().any(|u| matches!(u.trim(), "" | "."));
    let bao_ok = a.bao_attestation_verified;
    let extra = [
        (claim_units.len() > max).then(|| format!("claim units > {max}")),
        bad.then(|| "whole-repo '.' or empty claim unit forbidden".into()),
        (!bao_ok).then(|| "Valence Ed25519 / 16 KiB Bao attestation not verified".into()),
    ];
    let outcome = classify_outcome(&cairn_verdict, extra.into_iter().flatten().collect());
    let l = ["cairn", "land", &auth.change_id, "--today", "--execute"];
    let ok = matches!(outcome, DaemonCycleOutcome::LandedReady);
    let land_argv = if ok {
        l.map(str::to_owned).into()
    } else {
        vec![]
    };
    let channel = cairn_verdict.ouroboros_verdict.channel_name.clone();
    let mut r = mk! { OuroborosDaemonCycleReceipt { schema: OUROBOROS_DAEMON_CYCLE_SCHEMA.into(), change_id: auth.change_id, channel, claim_units, claim_released: true, bao_attestation_verified: bao_ok, bao_attestation_digest: bao_dig, outcome, cairn_verdict, land_argv, cycle_digest: fp, non_claims: vec!["autonomous daemon receipt verifies constitutional and Cairn gates only, not remote runtime health".into(), "offline cycle evaluation does not execute cairn land or substitute for live multi-host Rising-Tide runs".into()] } };
    r.cycle_digest = compute_digest(&r);
    Ok(r)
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
        assert_eq!(first.schema, OUROBOROS_DAEMON_CYCLE_SCHEMA);
        assert!(first.admitted());
        assert_eq!(first.outcome, DaemonCycleOutcome::LandedReady);
        assert!(first.claim_released);
        assert!(!first.non_claims.is_empty());
        assert_eq!(
            first.land_argv,
            vec!["cairn", "land", "fix-views", "--today", "--execute"]
        );
        Ok(())
    }

    #[test]
    fn negative_deny_channel_isolation_and_self_attestation_fail_closed() -> TestResult {
        let mut on_main = clean_daemon_args();
        on_main.common.channel = "main".to_owned();
        let main_rcpt = run_ouroboros_daemon_cycle(on_main)?;
        assert!(!main_rcpt.admitted());
        assert!(main_rcpt.claim_released);
        assert!(main_rcpt.land_argv.is_empty());
        assert!(matches!(
            main_rcpt.outcome,
            DaemonCycleOutcome::Rejected { .. }
        ));

        let mut wrong_channel = clean_daemon_args();
        wrong_channel.common.channel = "ouroboros/fix-views".to_owned();
        let wrong_rcpt = run_ouroboros_daemon_cycle(wrong_channel)?;
        assert!(!wrong_rcpt.admitted());
        assert!(wrong_rcpt.claim_released);
        assert!(wrong_rcpt.land_argv.is_empty());

        let mut self_attest = clean_daemon_args();
        self_attest
            .common
            .candidate_gen
            .clone_from(&self_attest.common.trusted_gen);
        let self_rcpt = run_ouroboros_daemon_cycle(self_attest)?;
        assert!(!self_rcpt.admitted());
        assert!(self_rcpt.claim_released);
        assert!(self_rcpt.land_argv.is_empty());
        assert!(matches!(
            self_rcpt.outcome,
            DaemonCycleOutcome::Rejected { .. }
        ));
        Ok(())
    }

    #[test]
    fn negative_deny_circuit_breaker_halts_at_two_attempts() -> TestResult {
        let mut args = clean_daemon_args();
        args.prior_attempts = MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT;
        let rcpt = run_ouroboros_daemon_cycle(args)?;
        assert!(!rcpt.admitted());
        assert!(rcpt.claim_released);
        assert!(rcpt.land_argv.is_empty());
        assert!(!rcpt.non_claims.is_empty());
        assert_eq!(
            rcpt.outcome,
            DaemonCycleOutcome::CircuitOpenEscalation {
                prior_attempts: 2,
                max_attempts: 2,
            }
        );
        Ok(())
    }

    #[test]
    fn negative_deny_out_of_footprint_bao_unverified_and_claim_hygiene_fail_closed() -> TestResult {
        let mut oos = clean_daemon_args();
        oos.common
            .changed
            .push("crates/kiln-cli/src/main.rs".to_owned());
        let oos_rcpt = run_ouroboros_daemon_cycle(oos)?;
        assert!(!oos_rcpt.admitted());
        assert!(oos_rcpt.claim_released);
        assert!(oos_rcpt.land_argv.is_empty());
        assert_eq!(
            oos_rcpt.cairn_verdict.out_of_footprint_paths,
            vec!["crates/kiln-cli/src/main.rs".to_owned()]
        );

        let mut no_bao = clean_daemon_args();
        no_bao.bao_attestation_verified = false;
        let no_bao_rcpt = run_ouroboros_daemon_cycle(no_bao)?;
        assert!(!no_bao_rcpt.admitted());
        assert!(no_bao_rcpt.claim_released);
        assert!(no_bao_rcpt.land_argv.is_empty());

        let mut whole_repo = clean_daemon_args();
        whole_repo.claim_units = vec![".".to_owned()];
        let whole_rcpt = run_ouroboros_daemon_cycle(whole_repo)?;
        assert!(!whole_rcpt.admitted());
        assert!(whole_rcpt.claim_released);

        let mut too_many = clean_daemon_args();
        too_many.claim_units = (1..=7).map(|i| format!("unit-{i}")).collect();
        let too_many_rcpt = run_ouroboros_daemon_cycle(too_many)?;
        assert!(!too_many_rcpt.admitted());
        assert!(too_many_rcpt.claim_released);
        Ok(())
    }

    #[test]
    fn negative_deny_tcb_freeze_escalates_until_human_with_ban5() -> TestResult {
        let mut tcb = clean_daemon_args();
        tcb.common.changed = vec!["deny.toml".to_owned()];
        tcb.footprint = vec!["deny.toml".to_owned()];
        tcb.claim_units = vec!["deny.toml".to_owned()];

        let blocked = run_ouroboros_daemon_cycle(tcb.clone())?;
        assert!(!blocked.admitted());
        assert!(blocked.claim_released);
        assert!(blocked.land_argv.is_empty());
        assert!(!blocked.non_claims.is_empty());
        assert_eq!(
            blocked.outcome,
            DaemonCycleOutcome::EscalatedTcbApprovalRequired {
                tcb_paths: vec!["deny.toml".to_owned()],
            }
        );

        tcb.tcb_approval = TcbApprovalArg::HumanOnly;
        let still_blocked = run_ouroboros_daemon_cycle(tcb.clone())?;
        assert!(!still_blocked.admitted());
        assert!(matches!(
            still_blocked.outcome,
            DaemonCycleOutcome::EscalatedTcbApprovalRequired { .. }
        ));

        tcb.tcb_approval = TcbApprovalArg::HumanWithBan5;
        let admitted = run_ouroboros_daemon_cycle(tcb)?;
        assert!(admitted.admitted());
        assert_eq!(admitted.outcome, DaemonCycleOutcome::LandedReady);
        assert!(admitted.claim_released);
        assert!(!admitted.land_argv.is_empty());
        Ok(())
    }
}
