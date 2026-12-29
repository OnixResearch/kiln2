//! Fail-closed autonomous Cairn-Ouroboros daemon cycle state machine (`kiln2 ouroboros-daemon`).
// r[impl kiln2.domain_authority.cairn_autonomous_daemon_loop]
// r[impl kiln2.domain_authority.ouroboros_daemon_constitutional_brakes]
use clap::Args;
use kiln_domain::{self as dom, Blake3Hex64, OuroborosDecision as Ov};
use serde::{Deserialize, Serialize};

use crate::commands as cmd;
use cmd::{CliError, OuroborosGateCommon, TcbApprovalArg, cli_args, dto, map_match, mk};

pub const OUROBOROS_DAEMON_CYCLE_SCHEMA: &str = "kiln2.ouroboros-daemon-cycle.v1";
cli_args! {
    OuroborosDaemonArgs { #[arg(long)] change_id: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] cairn_receipt: String, #[arg(long = "footprint")] footprint: Vec<String>, #[arg(long = "claim-unit")] claim_units: Vec<String>, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)] tcb_approval: TcbApprovalArg, #[arg(long)] merge_safety_passed: bool, #[arg(long)] contracts_verified: bool, #[arg(long)] bao_attestation_verified: bool, #[arg(long)] bao_attestation_digest: Option<String> }
}
macro_rules! tagged_enum { ($vis:vis $name:ident { $($body:tt)* }) => { #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(tag = "status", rename_all = "snake_case")] $vis enum $name { $($body)* } }; }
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
}
