//! Pure `#![no_std]` Anti-Goodhart Recursive Self-Improvement (RSI) Promotion Gate.
//!
//! Backed by `campaign-core` canonical candidate identities and composed over
//! [`crate::ouroboros::evaluate_ouroboros_proposal`], enforcing all 6 Anti-Goodhart laws:
//! 1. Three-party separation & Ouroboros constitutional TCB freeze
//! 2. Zero weaker Octet drift + differential shadow parity + 100% mutant kill rate (`10_000` bps)
//! 3. Strict multi-axis Pareto dominance across `>= 3` paired deterministic seeds (zero regression)
//! 4. Sealed out-of-band holdout oracle verified by Bao root
//! 5. Double-bootstrap Bao fixed-point equality (`stage1_bao_root == stage2_bao_root`)
//! 6. Non-substitutable Rising-Tide promotion & explicit `non_claims`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use campaign_core::{Id, IdKind, derive_id};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::Blake3Hex64;
use crate::ouroboros::{OuroborosCandidate, OuroborosError, evaluate_ouroboros_proposal};

/// Canonical schema identifier for Anti-Goodhart RSI promotion verdicts.
pub const RSI_PROMOTION_SCHEMA: &str = "kiln2.rsi-anti-goodhart.v1";
/// Minimum independent paired A/B deterministic seeds required to claim Pareto improvement.
pub const MIN_PAIRED_SEEDS: usize = 3;
/// Required mutant/negative-DENY kill rate in basis points (100.00%).
pub const REQUIRED_MUTANT_KILL_BPS: u16 = 10_000;

/// Multi-axis engineering metric vector (lower is better on every axis; zero single-scalar gaming).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiMetricsVector {
    pub shipped_prod_loc: u64,
    pub vein_duplicate_groups: u64,
    pub eval_p95_micros: u64,
    pub preserves_wire_bytes: u64,
}

/// One paired A/B trial comparing trusted `kiln2_N` vs candidate `kiln2_{N+1}` on identical seed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedTrialSample {
    pub seed: u64,
    pub baseline: RsiMetricsVector,
    pub candidate: RsiMetricsVector,
}

/// Outcome of multi-axis paired Pareto dominance checking.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "pareto", rename_all = "snake_case")]
pub enum ParetoVerdict {
    StrictlyDominates { improved_axes: Vec<String> },
    NoImprovementOrNoise,
    Regressed { seed: u64, axis: String },
}

/// Sealed holdout & verification evidence supplied by frozen evaluator `kiln2_N`.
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

/// Complete fail-closed input to [`evaluate_anti_goodhart_rsi_gate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntiGoodhartRsiInput {
    pub campaign_tag: String,
    pub ouroboros: OuroborosCandidate,
    pub evidence: RsiVerificationEvidence,
    pub paired_trials: Vec<PairedTrialSample>,
}

/// Content-addressed Anti-Goodhart RSI promotion verdict with `campaign-core` candidate identity.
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

/// Typed validation error for malformed RSI inputs.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RsiError {
    #[error("campaign_tag must not be empty")]
    EmptyCampaignTag,
    #[error("ouroboros proposal validation error: {0}")]
    Ouroboros(#[from] OuroborosError),
}

fn check_sample_regressions(sample: &PairedTrialSample) -> Option<&'static str> {
    if sample.candidate.shipped_prod_loc > sample.baseline.shipped_prod_loc {
        return Some("shipped_prod_loc");
    }
    if sample.candidate.vein_duplicate_groups > sample.baseline.vein_duplicate_groups {
        return Some("vein_duplicate_groups");
    }
    if sample.candidate.eval_p95_micros > sample.baseline.eval_p95_micros {
        return Some("eval_p95_micros");
    }
    if sample.candidate.preserves_wire_bytes > sample.baseline.preserves_wire_bytes {
        return Some("preserves_wire_bytes");
    }
    None
}

/// Evaluate strict paired Pareto dominance across all deterministic trials (zero regression on
/// any axis in any trial, plus strict improvement on at least one axis across ALL trials).
pub fn evaluate_pareto_dominance(trials: &[PairedTrialSample]) -> ParetoVerdict {
    if trials.len() < MIN_PAIRED_SEEDS {
        return ParetoVerdict::NoImprovementOrNoise;
    }
    for sample in trials {
        if let Some(axis) = check_sample_regressions(sample) {
            return ParetoVerdict::Regressed {
                seed: sample.seed,
                axis: axis.to_string(),
            };
        }
    }
    let mut improved = Vec::new();
    if trials
        .iter()
        .all(|t| t.candidate.shipped_prod_loc < t.baseline.shipped_prod_loc)
    {
        improved.push("shipped_prod_loc".to_string());
    }
    if trials
        .iter()
        .all(|t| t.candidate.vein_duplicate_groups < t.baseline.vein_duplicate_groups)
    {
        improved.push("vein_duplicate_groups".to_string());
    }
    if trials
        .iter()
        .all(|t| t.candidate.eval_p95_micros < t.baseline.eval_p95_micros)
    {
        improved.push("eval_p95_micros".to_string());
    }
    if trials
        .iter()
        .all(|t| t.candidate.preserves_wire_bytes < t.baseline.preserves_wire_bytes)
    {
        improved.push("preserves_wire_bytes".to_string());
    }
    if improved.is_empty() {
        ParetoVerdict::NoImprovementOrNoise
    } else {
        ParetoVerdict::StrictlyDominates {
            improved_axes: improved,
        }
    }
}

fn collect_evidence_failures(
    input: &AntiGoodhartRsiInput,
    pareto: &ParetoVerdict,
    reasons: &mut Vec<String>,
) {
    if !input.evidence.octet_no_weaker_drift {
        reasons.push("Octet semantic drift check reported weaker preconditions/checks".to_string());
    }
    if input.evidence.mutant_kill_rate_bps < REQUIRED_MUTANT_KILL_BPS {
        reasons.push(format!(
            "mutant kill rate {} bps below required {} bps",
            input.evidence.mutant_kill_rate_bps, REQUIRED_MUTANT_KILL_BPS
        ));
    }
    if !input.evidence.sealed_holdout_passed {
        reasons.push("sealed out-of-band holdout oracle failed".to_string());
    }
    if input.evidence.stage1_bao_root != input.evidence.stage2_bao_root {
        reasons.push("double-bootstrap Bao fixed-point mismatch (stage1 != stage2)".to_string());
    }
    if input.paired_trials.len() < MIN_PAIRED_SEEDS {
        reasons.push(format!(
            "paired trial count {} below required minimum {MIN_PAIRED_SEEDS}",
            input.paired_trials.len()
        ));
    }
    match pareto {
        ParetoVerdict::StrictlyDominates { .. } => {}
        ParetoVerdict::NoImprovementOrNoise => {
            reasons.push(
                "candidate failed to strictly Pareto-dominate baseline across all seeds"
                    .to_string(),
            );
        }
        ParetoVerdict::Regressed { seed, axis } => {
            reasons.push(format!("Pareto regression on axis `{axis}` at seed {seed}"));
        }
    }
}

/// Evaluate all 6 Anti-Goodhart RSI laws fail-closed and return a content-addressed verdict.
pub fn evaluate_anti_goodhart_rsi_gate(
    input: &AntiGoodhartRsiInput,
) -> Result<RsiPromotionVerdict, RsiError> {
    let tag = input.campaign_tag.trim();
    if tag.is_empty() {
        return Err(RsiError::EmptyCampaignTag);
    }
    let ouro_verdict = evaluate_ouroboros_proposal(&input.ouroboros)?;
    let pareto = evaluate_pareto_dominance(&input.paired_trials);

    let mut reasons = Vec::new();
    if !ouro_verdict.decision.is_autonomous_admitted() {
        reasons.push("Ouroboros constitutional gate did not admit autonomous merge".to_string());
    }
    collect_evidence_failures(input, &pareto, &mut reasons);

    let gen_id = Id {
        kind: IdKind::Head,
        digest: *input.ouroboros.candidate_gen.as_bytes(),
    };
    let campaign_id = derive_id(IdKind::Candidate, tag.as_bytes(), &[gen_id]);
    let campaign_candidate_id = Blake3Hex64::hash_bytes(&campaign_id.digest);
    let promoted = reasons.is_empty();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.rsi-anti-goodhart.verdict.v1\0");
    hasher.update(campaign_candidate_id.as_bytes());
    hasher.update(ouro_verdict.verdict_digest.as_bytes());
    hasher.update(input.evidence.sealed_holdout_bao_root.as_bytes());
    hasher.update(input.evidence.stage1_bao_root.as_bytes());
    hasher.update(&[u8::from(promoted)]);
    let verdict_digest = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());

    Ok(RsiPromotionVerdict {
        schema: RSI_PROMOTION_SCHEMA.to_string(),
        campaign_candidate_id,
        promoted,
        pareto,
        reasons,
        verdict_digest,
        non_claims: vec![
            "Pareto improvement on measured axes does not guarantee unmeasured workload speedup"
                .to_string(),
            "sealed holdout pass does not replace fresh multi-host physical qualification"
                .to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ouroboros::TcbApprovalAttestation;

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
        let res = evaluate_anti_goodhart_rsi_gate(&sample_input());
        assert!(res.is_ok());
        if let Ok(v) = res {
            assert!(v.promoted);
            assert!(matches!(v.pareto, ParetoVerdict::StrictlyDominates { .. }));
        }
    }

    #[test]
    fn goodhart_cheats_fail_closed() {
        // 1. Regression on one axis while improving another MUST fail.
        let mut reg = sample_input();
        if let Some(first) = reg.paired_trials.first_mut() {
            first.candidate.preserves_wire_bytes = first.baseline.preserves_wire_bytes + 1;
        }
        assert!(evaluate_anti_goodhart_rsi_gate(&reg).is_ok_and(|v| !v.promoted));

        // 2. 99.99% mutant kill rate (1 surviving mutant) MUST fail.
        let mut mutant = sample_input();
        mutant.evidence.mutant_kill_rate_bps = 9_999;
        assert!(evaluate_anti_goodhart_rsi_gate(&mutant).is_ok_and(|v| !v.promoted));

        // 3. Double-bootstrap Bao fixed-point mismatch MUST fail.
        let mut bao_drift = sample_input();
        bao_drift.evidence.stage2_bao_root = Blake3Hex64::hash_bytes(b"drifted");
        assert!(evaluate_anti_goodhart_rsi_gate(&bao_drift).is_ok_and(|v| !v.promoted));

        // 4. TCB file modification MUST fail.
        let mut tcb = sample_input();
        tcb.ouroboros.changed_files = vec!["deny.toml".to_string()];
        assert!(evaluate_anti_goodhart_rsi_gate(&tcb).is_ok_and(|v| !v.promoted));
    }
}
