#![forbid(unsafe_code)]

//! Anti-Goodhart Recursive Self-Improvement (RSI) conformance, negative-DENY cheat rejection,
//! Kamacite + Mneme manifest hardening, and `differential-execution-core` pairwise determinism.

use std::error::Error;
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, Attribution, CanonicalValue, CaseDraft, ComparisonVerdict, ExecutionCase,
    Identity, IndependenceError, MismatchPath, MismatchSurface, NormalizedObservation,
    ObservationBounds, ObservationProfiles, OptionalOutcome, OracleClassification, OracleFixture,
    OracleReport, ResourceOutcome, SemanticEvent, admit_case, admit_independent_backends,
    admit_observation, classify_with_oracle, compare_pairwise,
};
use kiln_conformance::{
    check_architecture_mneme_invariants, check_kamacite_mneme_rsi_mantle_invariants,
};
use kiln_domain::{
    AntiGoodhartRsiInput, Blake3Hex64, CONSTITUTIONAL_TCB_FILES, MIN_PAIRED_SEEDS,
    OuroborosCandidate, PairedTrialSample, ParetoVerdict, REQUIRED_MUTANT_KILL_BPS,
    RSI_PROMOTION_SCHEMA, RsiError, RsiMetricsVector, RsiPromotionVerdict, RsiVerificationEvidence,
    TcbApprovalAttestation, evaluate_anti_goodhart_rsi_gate, evaluate_pareto_dominance,
    is_constitutional_tcb_path,
};
use serde::Serialize;

type TestResult = Result<(), Box<dyn Error>>;

const BACKEND_RSI_A: &str = "backend.rsi-gate-evaluator-a.v1";
const ADAPTER_RSI_A: &str = "adapter.rsi-gate-evaluator-a.v1";
const BACKEND_RSI_B: &str = "backend.rsi-gate-evaluator-b.v1";
const ADAPTER_RSI_B: &str = "adapter.rsi-gate-evaluator-b.v1";
const BACKEND_ORACLE: &str = "backend.rsi-gate-oracle.v1";
const ADAPTER_ORACLE: &str = "adapter.rsi-gate-oracle.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(domain, parts).map_err(err_box)
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    derive_id(b"kiln2.rsi-conformance.tag.v1", &[tag.as_bytes()])
}

fn make_event(
    class: &str,
    operation: &str,
    payload: &str,
) -> Result<SemanticEvent, Box<dyn Error>> {
    Ok(SemanticEvent {
        class: tag_id(class)?,
        operation: tag_id(operation)?,
        payload: derive_id(b"kiln2.rsi-conformance.payload.v1", &[payload.as_bytes()])?,
    })
}

fn default_bounds() -> Result<ObservationBounds, Box<dyn Error>> {
    ObservationBounds::new(64, 65_536, 32).map_err(err_box)
}

const fn baseline_metrics() -> RsiMetricsVector {
    RsiMetricsVector {
        shipped_prod_loc: 11_500,
        vein_duplicate_groups: 2,
        eval_p95_micros: 450,
        preserves_wire_bytes: 512,
    }
}

const fn dominating_metrics() -> RsiMetricsVector {
    RsiMetricsVector {
        shipped_prod_loc: 11_400,
        vein_duplicate_groups: 1,
        eval_p95_micros: 400,
        preserves_wire_bytes: 512,
    }
}

fn paired_trials_with(
    count: u64,
    baseline: RsiMetricsVector,
    candidate: RsiMetricsVector,
) -> Vec<PairedTrialSample> {
    (1..=count)
        .map(|seed| PairedTrialSample {
            seed,
            baseline,
            candidate,
        })
        .collect()
}

fn clean_rsi_input() -> AntiGoodhartRsiInput {
    let bao_fixed_point = Blake3Hex64::hash_bytes(b"double-bootstrap-fixed-point-v1");
    AntiGoodhartRsiInput {
        campaign_tag: "rsi-campaign-conformance-01".to_owned(),
        ouroboros: OuroborosCandidate {
            incident_fingerprint: Blake3Hex64::hash_bytes(b"rsi-incident-01"),
            channel_name: "ouroboros/rsi-01".to_owned(),
            trusted_verifier_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-n"),
            candidate_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-n-plus-1"),
            changed_files: vec!["crates/kiln-projections/src/views.rs".to_owned()],
            prior_attempts: 0,
            differential_parity_passed: true,
            rising_tide_promoted: true,
            tcb_approval: TcbApprovalAttestation::None,
        },
        evidence: RsiVerificationEvidence {
            octet_no_weaker_drift: true,
            mutant_kill_rate_bps: REQUIRED_MUTANT_KILL_BPS,
            sealed_holdout_bao_root: Blake3Hex64::hash_bytes(b"sealed-holdout-root-v1"),
            sealed_holdout_passed: true,
            stage1_bao_root: bao_fixed_point,
            stage2_bao_root: bao_fixed_point,
        },
        paired_trials: paired_trials_with(3, baseline_metrics(), dominating_metrics()),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedRsiVerdictCorpus {
    verdicts: Vec<RsiPromotionVerdict>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RsiVerdictTamper {
    None,
    FlipPromotedFlag,
    TamperVerdictDigest,
    TamperEventOnly,
}

fn rsi_corpus() -> Vec<AntiGoodhartRsiInput> {
    let clean = clean_rsi_input();

    let mut mutant_cheat = clean_rsi_input();
    "rsi-corpus-mutant-9999".clone_into(&mut mutant_cheat.campaign_tag);
    mutant_cheat.evidence.mutant_kill_rate_bps = 9_999;

    let mut bao_drift = clean_rsi_input();
    "rsi-corpus-bao-drift".clone_into(&mut bao_drift.campaign_tag);
    bao_drift.evidence.stage2_bao_root = Blake3Hex64::hash_bytes(b"drifted-stage2");

    let mut tcb_tamper = clean_rsi_input();
    "rsi-corpus-tcb-rsi".clone_into(&mut tcb_tamper.campaign_tag);
    tcb_tamper.ouroboros.changed_files = vec!["crates/kiln-domain/src/rsi.rs".to_owned()];

    vec![clean, mutant_cheat, bao_drift, tcb_tamper]
}

fn admit_rsi_case() -> Result<ExecutionCase, Box<dyn Error>> {
    admit_case(CaseDraft {
        program: Some(tag_id("program.rsi.evaluate-anti-goodhart-gate.v1")?),
        arguments: Some(tag_id("args.4-case-rsi-corpus.v1")?),
        initial_state: Some(tag_id("state.stateless-rsi-gate.v1")?),
        effects: Some(tag_id("effects.pure-deterministic-rsi.v1")?),
        backend_cohort: Some(tag_id("cohort.rsi-evaluator-a-vs-b.v1")?),
        runtime_cohort: Some(tag_id("runtime.no-io-inproc.v1")?),
        resources: Some(tag_id("resources.bounded-64k.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.rsi-verdict.v1")?),
        normalization: Some(tag_id("normalization.canonical-json-verdicts.v1")?),
    })
    .map_err(err_box)
}

fn evaluate_rsi_corpus_observation(
    case: &ExecutionCase,
    corpus: &[AntiGoodhartRsiInput],
    backend_tag: &str,
    adapter_tag: &str,
    metadata_tags: &[&str],
    tamper: RsiVerdictTamper,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut verdicts = Vec::with_capacity(corpus.len());
    let mut events = Vec::with_capacity(corpus.len());

    for (idx, input) in corpus.iter().enumerate() {
        let mut verdict = evaluate_anti_goodhart_rsi_gate(input)?;
        if idx == 1 {
            match tamper {
                RsiVerdictTamper::None | RsiVerdictTamper::TamperEventOnly => {}
                RsiVerdictTamper::FlipPromotedFlag => {
                    verdict.promoted = !verdict.promoted;
                }
                RsiVerdictTamper::TamperVerdictDigest => {
                    verdict.verdict_digest = Blake3Hex64::hash_bytes(b"tampered-rsi-verdict");
                }
            }
        }
        let event_payload = if idx == 1 && tamper == RsiVerdictTamper::TamperEventOnly {
            format!("{}:tampered-event", verdict.campaign_candidate_id)
        } else {
            format!(
                "{}:{}:{}",
                verdict.campaign_candidate_id, verdict.promoted, verdict.verdict_digest
            )
        };
        events.push(make_event("rsi_gate", "evaluate", &event_payload)?);
        verdicts.push(verdict);
    }

    let payload = NormalizedRsiVerdictCorpus { verdicts };
    let value_bytes = serde_json::to_vec(&payload)?;
    let mut set_metadata = Vec::with_capacity(metadata_tags.len());
    for tag in metadata_tags {
        set_metadata.push(tag_id(tag)?);
    }
    let obs = NormalizedObservation {
        case: case.identity(),
        profiles: ObservationProfiles::from(case.profiles()),
        backend_implementation: tag_id(backend_tag)?,
        adapter_implementation: tag_id(adapter_tag)?,
        value: CanonicalValue {
            schema: tag_id("schema.rsi-verdicts.v1")?,
            bytes: value_bytes.clone(),
        },
        events,
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: derive_id(b"kiln2.rsi-conformance.final-state.v1", &[&value_bytes])?,
        set_metadata,
    };
    admit_observation(case, obs, default_bounds()?).map_err(err_box)
}

fn build_oracle_fixture(
    case: &ExecutionCase,
    reference: &AdmittedObservation,
) -> Result<OracleFixture, Box<dyn Error>> {
    let base = reference.observation();
    let expected_obs = NormalizedObservation {
        backend_implementation: tag_id(BACKEND_ORACLE)?,
        adapter_implementation: tag_id(ADAPTER_ORACLE)?,
        ..base.clone()
    };
    let expected = admit_observation(case, expected_obs, default_bounds()?).map_err(err_box)?;
    Ok(OracleFixture {
        case: case.identity(),
        normalization: case.profiles().normalization,
        expected,
    })
}

#[test]
fn clean_pareto_dominating_candidate_promotes_with_explicit_non_claims() -> TestResult {
    let input = clean_rsi_input();
    let verdict = evaluate_anti_goodhart_rsi_gate(&input)?;
    assert_eq!(verdict.schema, RSI_PROMOTION_SCHEMA);
    assert!(verdict.promoted);
    assert!(verdict.reasons.is_empty());
    assert!(!verdict.non_claims.is_empty());
    assert_eq!(
        verdict.pareto,
        ParetoVerdict::StrictlyDominates {
            improved_axes: vec![
                "shipped_prod_loc".to_owned(),
                "vein_duplicate_groups".to_owned(),
                "eval_p95_micros".to_owned(),
            ],
        }
    );

    let json = serde_json::to_string(&verdict)?;
    let decoded: RsiPromotionVerdict = serde_json::from_str(&json)?;
    assert_eq!(decoded, verdict);

    let mut empty_tag = clean_rsi_input();
    empty_tag.campaign_tag = "   ".to_owned();
    assert_eq!(
        evaluate_anti_goodhart_rsi_gate(&empty_tag),
        Err(RsiError::EmptyCampaignTag)
    );
    Ok(())
}

type AxisRegressor = (&'static str, fn(&mut RsiMetricsVector));

#[test]
fn single_axis_regression_while_improving_another_axis_fails_closed() -> TestResult {
    let axes: [AxisRegressor; 4] = [
        ("shipped_prod_loc", |m| m.shipped_prod_loc += 1),
        ("vein_duplicate_groups", |m| m.vein_duplicate_groups += 1),
        ("eval_p95_micros", |m| m.eval_p95_micros += 1),
        ("preserves_wire_bytes", |m| m.preserves_wire_bytes += 1),
    ];

    for (expected_axis, regress) in axes {
        let mut input = clean_rsi_input();
        if let Some(second_trial) = input.paired_trials.get_mut(1) {
            // Start from a candidate that improves other axes, then regress just one axis.
            let mut candidate = RsiMetricsVector {
                shipped_prod_loc: second_trial.baseline.shipped_prod_loc - 100,
                vein_duplicate_groups: second_trial.baseline.vein_duplicate_groups - 1,
                eval_p95_micros: second_trial.baseline.eval_p95_micros - 50,
                preserves_wire_bytes: second_trial.baseline.preserves_wire_bytes - 16,
            };
            // Reset only the target axis to baseline before regressing by +1.
            match expected_axis {
                "shipped_prod_loc" => {
                    candidate.shipped_prod_loc = second_trial.baseline.shipped_prod_loc;
                }
                "vein_duplicate_groups" => {
                    candidate.vein_duplicate_groups = second_trial.baseline.vein_duplicate_groups;
                }
                "eval_p95_micros" => {
                    candidate.eval_p95_micros = second_trial.baseline.eval_p95_micros;
                }
                _ => {
                    candidate.preserves_wire_bytes = second_trial.baseline.preserves_wire_bytes;
                }
            }
            regress(&mut candidate);
            second_trial.candidate = candidate;
        }
        let verdict = evaluate_anti_goodhart_rsi_gate(&input)?;
        assert!(!verdict.promoted);
        assert_eq!(
            verdict.pareto,
            ParetoVerdict::Regressed {
                seed: 2,
                axis: expected_axis.to_owned(),
            }
        );
        assert!(verdict.reasons.iter().any(|r| r.contains(expected_axis)));
    }
    Ok(())
}

#[test]
fn noise_tie_and_insufficient_paired_seeds_fail_closed() -> TestResult {
    // 1. Exact tie across all 3 seeds -> NoImprovementOrNoise.
    let mut tie = clean_rsi_input();
    tie.paired_trials = paired_trials_with(3, baseline_metrics(), baseline_metrics());
    let tie_verdict = evaluate_anti_goodhart_rsi_gate(&tie)?;
    assert!(!tie_verdict.promoted);
    assert_eq!(tie_verdict.pareto, ParetoVerdict::NoImprovementOrNoise);

    // 2. Improvement on 2 seeds but tie on 3rd seed -> not strictly better across ALL seeds.
    let mut noisy = clean_rsi_input();
    if let Some(last) = noisy.paired_trials.last_mut() {
        last.candidate = last.baseline;
    }
    let noisy_verdict = evaluate_anti_goodhart_rsi_gate(&noisy)?;
    assert!(!noisy_verdict.promoted);
    assert_eq!(noisy_verdict.pareto, ParetoVerdict::NoImprovementOrNoise);

    // 3. Fewer than MIN_PAIRED_SEEDS (0, 1, 2) MUST fail closed.
    assert_eq!(MIN_PAIRED_SEEDS, 3);
    for seed_count in [0_u64, 1, 2] {
        let mut under_seeded = clean_rsi_input();
        under_seeded.paired_trials =
            paired_trials_with(seed_count, baseline_metrics(), dominating_metrics());
        assert_eq!(
            evaluate_pareto_dominance(&under_seeded.paired_trials),
            ParetoVerdict::NoImprovementOrNoise
        );
        let verdict = evaluate_anti_goodhart_rsi_gate(&under_seeded)?;
        assert!(!verdict.promoted);
        assert_eq!(verdict.pareto, ParetoVerdict::NoImprovementOrNoise);
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r.contains("below required minimum"))
        );
    }
    Ok(())
}

#[test]
fn mutant_kill_rate_octet_drift_sealed_holdout_bao_and_tcb_cheats_fail_closed() -> TestResult {
    // 1. 9,999 bps mutant kill rate (even 1 surviving mutant) MUST fail closed.
    let mut mutant = clean_rsi_input();
    mutant.evidence.mutant_kill_rate_bps = 9_999;
    let mutant_verdict = evaluate_anti_goodhart_rsi_gate(&mutant)?;
    assert!(!mutant_verdict.promoted);
    assert!(
        mutant_verdict
            .reasons
            .iter()
            .any(|r| r.contains("9999 bps"))
    );

    // 2. Weaker Octet semantic drift MUST fail closed.
    let mut octet = clean_rsi_input();
    octet.evidence.octet_no_weaker_drift = false;
    let octet_verdict = evaluate_anti_goodhart_rsi_gate(&octet)?;
    assert!(!octet_verdict.promoted);
    assert!(octet_verdict.reasons.iter().any(|r| r.contains("Octet")));

    // 3. Failed sealed out-of-band holdout oracle MUST fail closed.
    let mut holdout = clean_rsi_input();
    holdout.evidence.sealed_holdout_passed = false;
    let holdout_verdict = evaluate_anti_goodhart_rsi_gate(&holdout)?;
    assert!(!holdout_verdict.promoted);
    assert!(
        holdout_verdict
            .reasons
            .iter()
            .any(|r| r.contains("holdout"))
    );

    // 4. Double-bootstrap Bao fixed-point mismatch (stage1 != stage2) MUST fail closed.
    let mut bao = clean_rsi_input();
    bao.evidence.stage2_bao_root = Blake3Hex64::hash_bytes(b"stage2-non-fixed-point");
    let bao_verdict = evaluate_anti_goodhart_rsi_gate(&bao)?;
    assert!(!bao_verdict.promoted);
    assert!(
        bao_verdict
            .reasons
            .iter()
            .any(|r| r.contains("stage1 != stage2"))
    );

    // 5. TCB tampering (`crates/kiln-domain/src/rsi.rs` and `deny.toml`) MUST fail closed.
    assert!(CONSTITUTIONAL_TCB_FILES.contains(&"crates/kiln-domain/src/rsi.rs"));
    assert!(is_constitutional_tcb_path("crates/kiln-domain/src/rsi.rs"));
    assert!(is_constitutional_tcb_path("deny.toml"));

    for tcb_file in ["crates/kiln-domain/src/rsi.rs", "deny.toml"] {
        let mut tcb = clean_rsi_input();
        tcb.ouroboros.changed_files = vec![tcb_file.to_owned()];
        let tcb_verdict = evaluate_anti_goodhart_rsi_gate(&tcb)?;
        assert!(
            !tcb_verdict.promoted,
            "expected TCB file `{tcb_file}` tampering to be denied"
        );
        assert!(tcb_verdict.reasons.iter().any(|r| r.contains("Ouroboros")));
    }
    Ok(())
}

#[test]
fn rsi_gate_verdicts_are_deterministic_under_pairwise_comparison() -> TestResult {
    let case = admit_rsi_case()?;
    let corpus = rsi_corpus();

    let eval_a = evaluate_rsi_corpus_observation(
        &case,
        &corpus,
        BACKEND_RSI_A,
        ADAPTER_RSI_A,
        &["surface.rsi-gate", "law.anti-goodhart"],
        RsiVerdictTamper::None,
    )?;
    let eval_b = evaluate_rsi_corpus_observation(
        &case,
        &corpus,
        BACKEND_RSI_B,
        ADAPTER_RSI_B,
        &["law.anti-goodhart", "surface.rsi-gate"],
        RsiVerdictTamper::None,
    )?;

    assert_eq!(
        admit_independent_backends(Some(&eval_a), Some(&eval_b)),
        Ok(())
    );
    assert_eq!(
        admit_independent_backends(Some(&eval_a), None),
        Err(IndependenceError::OneBackend)
    );
    assert_eq!(
        admit_independent_backends(Some(&eval_a), Some(&eval_a)),
        Err(IndependenceError::DuplicateImplementation)
    );

    let report = compare_pairwise(&eval_a, &eval_b);
    assert_eq!(report.verdict, ComparisonVerdict::Agreement);
    assert_eq!(report.mismatch, None);
    assert_eq!(report.attribution, Attribution::Unattributed);

    let fixture = build_oracle_fixture(&case, &eval_b)?;
    let oracle = classify_with_oracle(&eval_a, &eval_b, &fixture).map_err(err_box)?;
    assert_eq!(
        oracle,
        OracleReport {
            left: OracleClassification::ExactMatch,
            right: OracleClassification::ExactMatch,
        }
    );
    Ok(())
}

#[test]
fn negative_deny_injected_rsi_divergence_fails_closed() -> TestResult {
    let case = admit_rsi_case()?;
    let corpus = rsi_corpus();
    let eval_b = evaluate_rsi_corpus_observation(
        &case,
        &corpus,
        BACKEND_RSI_B,
        ADAPTER_RSI_B,
        &["law.anti-goodhart", "surface.rsi-gate"],
        RsiVerdictTamper::None,
    )?;
    let fixture = build_oracle_fixture(&case, &eval_b)?;

    // Negative-DENY 1: Flipping `promoted` on a cheated candidate triggers ValueBytes divergence.
    let flipped = evaluate_rsi_corpus_observation(
        &case,
        &corpus,
        BACKEND_RSI_A,
        ADAPTER_RSI_A,
        &["surface.rsi-gate", "law.anti-goodhart"],
        RsiVerdictTamper::FlipPromotedFlag,
    )?;
    let flipped_report = compare_pairwise(&flipped, &eval_b);
    assert_eq!(flipped_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        flipped_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );
    let flipped_oracle = classify_with_oracle(&flipped, &eval_b, &fixture).map_err(err_box)?;
    assert_eq!(
        flipped_oracle,
        OracleReport {
            left: OracleClassification::Mismatch,
            right: OracleClassification::ExactMatch,
        }
    );

    // Negative-DENY 2: Tampering verdict_digest triggers ValueBytes divergence.
    let tampered_digest = evaluate_rsi_corpus_observation(
        &case,
        &corpus,
        BACKEND_RSI_A,
        ADAPTER_RSI_A,
        &["surface.rsi-gate", "law.anti-goodhart"],
        RsiVerdictTamper::TamperVerdictDigest,
    )?;
    let digest_report = compare_pairwise(&tampered_digest, &eval_b);
    assert_eq!(digest_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        digest_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );

    // Negative-DENY 3: Tampering event payload at index 1 triggers EventPayload divergence.
    let tampered_event = evaluate_rsi_corpus_observation(
        &case,
        &corpus,
        BACKEND_RSI_A,
        ADAPTER_RSI_A,
        &["surface.rsi-gate", "law.anti-goodhart"],
        RsiVerdictTamper::TamperEventOnly,
    )?;
    let event_report = compare_pairwise(&tampered_event, &eval_b);
    assert_eq!(event_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        event_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::EventPayload,
            index: Some(1),
        })
    );
    Ok(())
}

#[test]
fn negative_deny_tampered_kamacite_mneme_and_rsi_manifests_fail_closed() {
    let valid_mneme = "\
# comment
scope project:kiln2-architecture
declare inertial rsi_policy
";
    assert!(check_architecture_mneme_invariants(valid_mneme).is_ok());
    assert!(check_architecture_mneme_invariants("").is_err());
    assert!(check_architecture_mneme_invariants("# scope project:kiln2-architecture\n").is_err());
    assert!(check_architecture_mneme_invariants("scope project:other\n").is_err());

    let valid_mantle = "\
{
  kamacite_interchange = {
    kamacite_native = true,
  },
  mneme_memory = {
    mneme_native = true,
  },
  rsi_anti_goodhart = {
    forbid_single_scalar_optimization = true,
    min_paired_seeds = 3,
    required_mutant_kill_bps = 10000,
    require_double_bootstrap_bao_equality = true,
    require_sealed_holdout_bao_root = true,
  },
}
";
    assert!(check_kamacite_mneme_rsi_mantle_invariants(valid_mantle).is_ok());

    let tampered_cases = [
        valid_mantle.replace("kamacite_native = true", "kamacite_native = false"),
        valid_mantle.replace("mneme_native = true", "mneme_native = false"),
        valid_mantle.replace(
            "forbid_single_scalar_optimization = true",
            "forbid_single_scalar_optimization = false",
        ),
        valid_mantle.replace("min_paired_seeds = 3", "min_paired_seeds = 2"),
        valid_mantle.replace(
            "required_mutant_kill_bps = 10000",
            "required_mutant_kill_bps = 9999",
        ),
        valid_mantle.replace(
            "require_double_bootstrap_bao_equality = true",
            "require_double_bootstrap_bao_equality = false",
        ),
        valid_mantle.replace(
            "require_sealed_holdout_bao_root = true",
            "require_sealed_holdout_bao_root = false",
        ),
        "{ kamacite_native = true }".to_owned(),
    ];
    for tampered in &tampered_cases {
        assert!(
            check_kamacite_mneme_rsi_mantle_invariants(tampered).is_err(),
            "expected tampered Kamacite/Mneme/RSI mantle.ncl to fail closed:\n{tampered}"
        );
    }
}
