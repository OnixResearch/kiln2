//! Pure `#![no_std]` Anti-Goodhart Recursive Self-Improvement (RSI) Promotion Gate backed by
//! `campaign-core`, [`crate::ouroboros`], and [`crate::ouroboros::EvidenceReceiptPort`].

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use campaign_core::{Id, IdKind, derive_id};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::{Blake3Hex64, domain_hash_parts};
use crate::ouroboros::{
    EvidenceReceipt, EvidenceReceiptError, EvidenceReceiptPort, OuroborosCandidate, OuroborosError,
    OuroborosVerdict, evaluate_ouroboros_proposal,
};

pub const RSI_PROMOTION_SCHEMA: &str = "kiln2.rsi-anti-goodhart.v1";
pub const MIN_PAIRED_SEEDS: usize = 3;
pub const REQUIRED_MUTANT_KILL_BPS: u16 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiMetricsVector {
    pub shipped_prod_loc: u64,
    pub vein_duplicate_groups: u64,
    pub eval_p95_micros: u64,
    pub preserves_wire_bytes: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedTrialSample {
    pub seed: u64,
    pub baseline: RsiMetricsVector,
    pub candidate: RsiMetricsVector,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "pareto", rename_all = "snake_case")]
pub enum ParetoVerdict {
    StrictlyDominates { improved_axes: Vec<String> },
    NoImprovementOrNoise,
    Regressed { seed: u64, axis: String },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiVerificationEvidence {
    pub octet_no_weaker_drift: bool,
    pub mutant_kill_rate_bps: u16,
    pub sealed_holdout_bao_root: Blake3Hex64,
    pub sealed_holdout_passed: bool,
    pub stage1_bao_root: Blake3Hex64,
    pub stage2_bao_root: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntiGoodhartRsiInput {
    pub campaign_tag: String,
    pub ouroboros: OuroborosCandidate,
    pub evidence: RsiVerificationEvidence,
    pub paired_trials: Vec<PairedTrialSample>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiPromotionVerdict {
    pub schema: String,
    pub campaign_candidate_id: Blake3Hex64,
    pub promoted: bool,
    pub pareto: ParetoVerdict,
    pub reasons: Vec<String>,
    pub verdict_digest: Blake3Hex64,
    pub non_claims: Vec<String>,
}
impl RsiPromotionVerdict {
    pub fn to_evidence_receipt(
        &self,
        port: &impl EvidenceReceiptPort,
        parent: Option<Blake3Hex64>,
    ) -> Result<EvidenceReceipt, EvidenceReceiptError> {
        port.attest_receipt(
            &self.schema,
            parent,
            self.verdict_digest,
            self.promoted,
            &self.non_claims,
        )
    }
}
pub fn verify_ouroboros_rsi_evidence_chain(
    port: &impl EvidenceReceiptPort,
    ouroboros: &OuroborosVerdict,
    rsi: &RsiPromotionVerdict,
) -> Result<Blake3Hex64, EvidenceReceiptError> {
    let parent = ouroboros.to_evidence_receipt(port, None)?;
    let child = rsi.to_evidence_receipt(port, Some(parent.receipt_digest))?;
    port.verify_lineage(&[parent, child])
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RsiError {
    #[error("campaign_tag must not be empty")]
    EmptyCampaignTag,
    #[error("ouroboros proposal validation error: {0}")]
    Ouroboros(#[from] OuroborosError),
}
type RsiAxis = (&'static str, fn(&RsiMetricsVector) -> u64);
const RSI_AXES: [RsiAxis; 4] = [
    ("shipped_prod_loc", |v| v.shipped_prod_loc),
    ("vein_duplicate_groups", |v| v.vein_duplicate_groups),
    ("eval_p95_micros", |v| v.eval_p95_micros),
    ("preserves_wire_bytes", |v| v.preserves_wire_bytes),
];
pub fn evaluate_pareto_dominance(trials: &[PairedTrialSample]) -> ParetoVerdict {
    if trials.len() < MIN_PAIRED_SEEDS {
        return ParetoVerdict::NoImprovementOrNoise;
    }
    for s in trials {
        if let Some((axis, _)) = RSI_AXES
            .iter()
            .find(|(_, f)| f(&s.candidate) > f(&s.baseline))
        {
            return ParetoVerdict::Regressed {
                seed: s.seed,
                axis: (*axis).into(),
            };
        }
    }
    let improved_axes: Vec<String> = RSI_AXES
        .iter()
        .filter(|(_, f)| trials.iter().all(|t| f(&t.candidate) < f(&t.baseline)))
        .map(|(axis, _)| (*axis).into())
        .collect();
    if improved_axes.is_empty() {
        ParetoVerdict::NoImprovementOrNoise
    } else {
        ParetoVerdict::StrictlyDominates { improved_axes }
    }
}
fn collect_evidence_failures(i: &AntiGoodhartRsiInput, p: &ParetoVerdict, rs: &mut Vec<String>) {
    if !i.evidence.octet_no_weaker_drift {
        rs.push("Octet semantic drift check reported weaker preconditions/checks".into());
    }
    if i.evidence.mutant_kill_rate_bps < REQUIRED_MUTANT_KILL_BPS {
        rs.push(format!(
            "mutant kill rate {} bps below required {REQUIRED_MUTANT_KILL_BPS} bps",
            i.evidence.mutant_kill_rate_bps
        ));
    }
    if !i.evidence.sealed_holdout_passed {
        rs.push("sealed out-of-band holdout oracle failed".into());
    }
    if i.evidence.stage1_bao_root != i.evidence.stage2_bao_root {
        rs.push("double-bootstrap Bao fixed-point mismatch (stage1 != stage2)".into());
    }
    if i.paired_trials.len() < MIN_PAIRED_SEEDS {
        rs.push(format!(
            "paired trial count {} below required minimum {MIN_PAIRED_SEEDS}",
            i.paired_trials.len()
        ));
    }
    match p {
        ParetoVerdict::StrictlyDominates { .. } => {}
        ParetoVerdict::NoImprovementOrNoise => {
            rs.push(
                "candidate failed to strictly Pareto-dominate baseline across all seeds".into(),
            );
        }
        ParetoVerdict::Regressed { seed, axis } => {
            rs.push(format!("Pareto regression on axis `{axis}` at seed {seed}"));
        }
    }
}
// r[impl kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation]
pub fn evaluate_anti_goodhart_rsi_gate(
    input: &AntiGoodhartRsiInput,
) -> Result<RsiPromotionVerdict, RsiError> {
    let tag = input.campaign_tag.trim();
    if tag.is_empty() {
        return Err(RsiError::EmptyCampaignTag);
    }
    let ouro = evaluate_ouroboros_proposal(&input.ouroboros)?;
    let pareto = evaluate_pareto_dominance(&input.paired_trials);
    let mut reasons = Vec::new();
    if !ouro.decision.is_autonomous_admitted() {
        reasons.push("Ouroboros constitutional gate did not admit autonomous merge".into());
    }
    collect_evidence_failures(input, &pareto, &mut reasons);
    let head = Id {
        kind: IdKind::Head,
        digest: *input.ouroboros.candidate_gen.as_bytes(),
    };
    let cid =
        Blake3Hex64::hash_bytes(&derive_id(IdKind::Candidate, tag.as_bytes(), &[head]).digest);
    let promoted = reasons.is_empty();
    let verdict_digest = Blake3Hex64::hash_bytes(&domain_hash_parts(&[
        b"kiln2.rsi-anti-goodhart.verdict.v1\0",
        cid.as_bytes(),
        ouro.verdict_digest.as_bytes(),
        input.evidence.sealed_holdout_bao_root.as_bytes(),
        input.evidence.stage1_bao_root.as_bytes(),
        &[u8::from(promoted)],
    ]));
    Ok(RsiPromotionVerdict {
        schema: RSI_PROMOTION_SCHEMA.into(),
        campaign_candidate_id: cid,
        promoted,
        pareto,
        reasons,
        verdict_digest,
        non_claims: vec![
            "Pareto improvement on measured axes does not guarantee unmeasured workload speedup"
                .into(),
            "sealed holdout pass does not replace fresh multi-host physical qualification".into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;
    use crate::ouroboros::{Blake3EvidenceReceiptPort, TcbApprovalAttestation};

    fn sample_input() -> AntiGoodhartRsiInput {
        let base = RsiMetricsVector {
            shipped_prod_loc: 11_000,
            vein_duplicate_groups: 2,
            eval_p95_micros: 450,
            preserves_wire_bytes: 512,
        };
        let better = RsiMetricsVector {
            shipped_prod_loc: 10_900,
            vein_duplicate_groups: 1,
            eval_p95_micros: 400,
            preserves_wire_bytes: 512,
        };
        let bao = Blake3Hex64::hash_bytes(b"stage-bao-fixed-point");
        AntiGoodhartRsiInput {
            campaign_tag: "rsi-campaign-01".to_string(),
            ouroboros: OuroborosCandidate {
                incident_fingerprint: Blake3Hex64::hash_bytes(b"inc-1"),
                channel_name: "ouroboros/rsi-01".to_string(),
                trusted_verifier_gen: Blake3Hex64::hash_bytes(b"gen-n"),
                candidate_gen: Blake3Hex64::hash_bytes(b"gen-n1"),
                changed_files: vec!["crates/kiln-projections/src/views.rs".to_string()],
                prior_attempts: 0,
                differential_parity_passed: true,
                rising_tide_promoted: true,
                tcb_approval: TcbApprovalAttestation::None,
            },
            evidence: RsiVerificationEvidence {
                octet_no_weaker_drift: true,
                mutant_kill_rate_bps: REQUIRED_MUTANT_KILL_BPS,
                sealed_holdout_bao_root: Blake3Hex64::hash_bytes(b"holdout-bao"),
                sealed_holdout_passed: true,
                stage1_bao_root: bao,
                stage2_bao_root: bao,
            },
            paired_trials: vec![
                PairedTrialSample {
                    seed: 1,
                    baseline: base,
                    candidate: better,
                },
                PairedTrialSample {
                    seed: 2,
                    baseline: base,
                    candidate: better,
                },
                PairedTrialSample {
                    seed: 3,
                    baseline: base,
                    candidate: better,
                },
            ],
        }
    }

    #[test]
    fn clean_pareto_dominating_candidate_promotes() {
        let input = sample_input();
        let res = evaluate_anti_goodhart_rsi_gate(&input);
        assert!(res.is_ok());
        if let (Ok(ouro), Ok(rsi)) = (evaluate_ouroboros_proposal(&input.ouroboros), res) {
            assert!(rsi.promoted);
            assert!(matches!(
                rsi.pareto,
                ParetoVerdict::StrictlyDominates { .. }
            ));
            let head = verify_ouroboros_rsi_evidence_chain(&Blake3EvidenceReceiptPort, &ouro, &rsi);
            assert!(head.is_ok());
        }
    }

    #[test]
    fn goodhart_cheats_fail_closed() {
        let mut reg = sample_input();
        if let Some(first) = reg.paired_trials.first_mut() {
            first.candidate.preserves_wire_bytes = first.baseline.preserves_wire_bytes + 1;
        }
        assert!(evaluate_anti_goodhart_rsi_gate(&reg).is_ok_and(|v| !v.promoted));

        let mut mutant = sample_input();
        mutant.evidence.mutant_kill_rate_bps = 9_999;
        assert!(evaluate_anti_goodhart_rsi_gate(&mutant).is_ok_and(|v| !v.promoted));

        let mut bao_drift = sample_input();
        bao_drift.evidence.stage2_bao_root = Blake3Hex64::hash_bytes(b"drifted");
        assert!(evaluate_anti_goodhart_rsi_gate(&bao_drift).is_ok_and(|v| !v.promoted));

        let mut tcb = sample_input();
        tcb.ouroboros.changed_files = vec!["deny.toml".to_string()];
        assert!(evaluate_anti_goodhart_rsi_gate(&tcb).is_ok_and(|v| !v.promoted));
    }

    #[test]
    fn negative_deny_rsi_evidence_chain_rejects_unpromoted_or_empty_non_claims() {
        let port = Blake3EvidenceReceiptPort;
        let mut bad = sample_input();
        bad.evidence.mutant_kill_rate_bps = 9_999;
        if let (Ok(ouro), Ok(mut rsi)) = (
            evaluate_ouroboros_proposal(&bad.ouroboros),
            evaluate_anti_goodhart_rsi_gate(&bad),
        ) {
            assert_eq!(
                verify_ouroboros_rsi_evidence_chain(&port, &ouro, &rsi),
                Err(EvidenceReceiptError::RisingTideDenied)
            );
            rsi.promoted = true;
            rsi.non_claims.clear();
            assert_eq!(
                verify_ouroboros_rsi_evidence_chain(&port, &ouro, &rsi),
                Err(EvidenceReceiptError::EmptyNonClaims)
            );
        }
    }
}
