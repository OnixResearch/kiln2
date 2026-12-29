#![forbid(unsafe_code)]

//! Anti-Goodhart Recursive Self-Improvement (RSI) conformance, negative-DENY cheat rejection,
//! Kamacite + Mneme manifest hardening, and `differential-execution-core` pairwise determinism.

use std::error::Error;
use std::fmt;
use std::path::Path;

use differential_execution_core::{
    AdmittedObservation, Attribution, CanonicalValue, CaseDraft, ComparisonVerdict, ExecutionCase,
    Identity, IndependenceError, MismatchPath, MismatchSurface, NormalizedObservation,
    ObservationBounds, ObservationProfiles, OptionalOutcome, OracleClassification, OracleFixture,
    OracleReport, ResourceOutcome, SemanticEvent, admit_case, admit_independent_backends,
    admit_observation, classify_with_oracle, compare_pairwise,
};
use kiln_conformance::{
    MAX_PROD_RUST_LOC, MAX_WORKSPACE_CRATES, PURE_CORE_CRATES, REQUIRED_RSI_CAMPAIGN_WORKFLOW,
    RsiFindingSource, RsiTriggerFinding, SUBTRACTIVE_RSI_CAMPAIGN_SCHEMA,
    SubtractiveRsiCampaignInput, check_architecture_mneme_invariants,
    check_kamacite_mneme_rsi_mantle_invariants, check_lattice_sim_all_branches_output,
    check_ouroboros_contracts_invariants, check_rsi_campaign_workflow_invariants,
    discover_workspace_root, evaluate_subtractive_rsi_campaign,
    evaluate_subtractive_rsi_campaign_with_workflow,
};
use kiln_domain::{
    AntiGoodhartRsiInput, Blake3Hex64, CONSTITUTIONAL_TCB_FILES, CapabilityError, MIN_PAIRED_SEEDS,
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

fn clean_subtractive_campaign_input() -> SubtractiveRsiCampaignInput {
    let rsi_input = clean_rsi_input();
    let expected_holdout_bao_root = rsi_input.evidence.sealed_holdout_bao_root;
    SubtractiveRsiCampaignInput {
        campaign_workflow_path: REQUIRED_RSI_CAMPAIGN_WORKFLOW.to_owned(),
        ouroboros_contract_verified: true,
        findings: vec![
            RsiTriggerFinding {
                source: RsiFindingSource::VeinDuplicateCluster,
                rule_id: "vein/duplicate-cluster".to_owned(),
                target_path: "crates/kiln-projections/src/views.rs".to_owned(),
                summary: "Deduplicate projection cursor helper reducing shipped LOC by 100"
                    .to_owned(),
            },
            RsiTriggerFinding {
                source: RsiFindingSource::CargoOctetShiftLeft,
                rule_id: "octet.pure_core.parse_dont_validate".to_owned(),
                target_path: "crates/kiln-projections/src/views.rs".to_owned(),
                summary: "Replace raw string check with validated domain newtype".to_owned(),
            },
        ],
        rsi_input,
        expected_holdout_bao_root,
        workspace_crate_count: MAX_WORKSPACE_CRATES,
        shipped_prod_loc_after: 11_400,
        pure_core_crates_verified: PURE_CORE_CRATES.len(),
        cve_count: 0,
        octet_findings: 0,
        vein_findings: 0,
        non_claims: vec![
            "subtractive Pareto promotion does not replace fresh multi-host physical qualification"
                .to_owned(),
        ],
    }
}

fn synthetic_placeholder_digest(hex_digit: &str) -> Result<Blake3Hex64, Box<dyn Error>> {
    let raw = format!("b3:{}", hex_digit.repeat(64));
    assert_eq!(
        Blake3Hex64::parse_non_placeholder_wire(&raw),
        Err(CapabilityError::PlaceholderDigestForbidden)
    );
    Blake3Hex64::parse(&raw).map_err(err_box)
}

#[test]
fn overnight_subtractive_rsi_campaign_promotes_vein_and_octet_cairn_against_live_workflow()
-> TestResult {
    let root = discover_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let input = clean_subtractive_campaign_input();
    let report = evaluate_subtractive_rsi_campaign_with_workflow(&root, &input)?;
    let repeat = evaluate_subtractive_rsi_campaign(&input);

    assert_eq!(report, repeat);
    assert_eq!(report.schema, SUBTRACTIVE_RSI_CAMPAIGN_SCHEMA);
    assert!(report.is_promoted());
    assert_eq!(report.finding_count, 2);
    assert!(!report.non_claims.is_empty());
    let Some(verdict) = &report.rsi_verdict else {
        return Err("expected Some(RsiPromotionVerdict) on promoted campaign".into());
    };
    assert!(verdict.promoted);
    assert!(matches!(
        verdict.pareto,
        ParetoVerdict::StrictlyDominates { .. }
    ));

    let live_sim = "Workflow 'kiln2-rsi-campaign' simulation: scenarios=1, completed=1, deadlocked=0, branches=1/1 (100%)";
    assert!(check_lattice_sim_all_branches_output("kiln2-rsi-campaign", live_sim).is_ok());
    Ok(())
}

#[test]
fn negative_deny_subtractive_rsi_campaign_rejects_goodharting_and_loc_regression() {
    // 1. Single-scalar Goodharting: shrink p95 latency while regressing shipped_prod_loc (+1).
    let mut loc_reg = clean_subtractive_campaign_input();
    if let Some(trial) = loc_reg.rsi_input.paired_trials.first_mut() {
        trial.candidate.shipped_prod_loc = trial.baseline.shipped_prod_loc + 1;
        trial.candidate.eval_p95_micros = trial.baseline.eval_p95_micros - 100;
    }
    let loc_report = evaluate_subtractive_rsi_campaign(&loc_reg);
    assert!(!loc_report.is_promoted());
    assert!(loc_report.has_violation("E_RSI_ANTI_GOODHART_DENIED"));
    assert!(loc_report.has_reason_containing("shipped_prod_loc"));

    // 2. Fewer than 3 deterministic seeds fails closed.
    let mut under_seeded = clean_subtractive_campaign_input();
    under_seeded.rsi_input.paired_trials.truncate(2);
    let seed_report = evaluate_subtractive_rsi_campaign(&under_seeded);
    assert!(!seed_report.is_promoted());
    assert!(seed_report.has_reason_containing("below required minimum"));

    // 3. Exceeding workspace LOC ceiling, crate ceiling, or pure-core coverage fails closed.
    let mut loc_cap = clean_subtractive_campaign_input();
    loc_cap.shipped_prod_loc_after = MAX_PROD_RUST_LOC + 1;
    assert!(evaluate_subtractive_rsi_campaign(&loc_cap).has_violation("E_RSI_LOC_CEILING_BREACH"));

    let mut crate_cap = clean_subtractive_campaign_input();
    crate_cap.workspace_crate_count = MAX_WORKSPACE_CRATES + 1;
    assert!(
        evaluate_subtractive_rsi_campaign(&crate_cap).has_violation("E_RSI_CRATE_CEILING_BREACH")
    );

    let mut pure_core = clean_subtractive_campaign_input();
    pure_core.pure_core_crates_verified = PURE_CORE_CRATES.len().saturating_sub(1);
    assert!(
        evaluate_subtractive_rsi_campaign(&pure_core).has_violation("E_RSI_PURE_CORE_COVERAGE")
    );

    // 4. Omitting vein / cargo-octet trigger findings fails closed.
    let mut no_findings = clean_subtractive_campaign_input();
    no_findings.findings.clear();
    assert!(
        evaluate_subtractive_rsi_campaign(&no_findings)
            .has_violation("E_RSI_MISSING_TRIGGER_FINDINGS")
    );
}

#[test]
fn negative_deny_subtractive_rsi_campaign_rejects_mutant_holdout_bootstrap_and_placeholders()
-> TestResult {
    // 1. Sub-100% mutant kill fails closed.
    let mut mutant_miss = clean_subtractive_campaign_input();
    mutant_miss.rsi_input.evidence.mutant_kill_rate_bps = 9_999;
    let m_rep = evaluate_subtractive_rsi_campaign(&mutant_miss);
    assert!(!m_rep.is_promoted());
    assert!(m_rep.has_reason_containing("9999 bps"));

    // 2. Weaker Octet drift and failed/mismatched sealed holdout Bao root fail closed.
    let mut weak_octet = clean_subtractive_campaign_input();
    weak_octet.rsi_input.evidence.octet_no_weaker_drift = false;
    assert!(!evaluate_subtractive_rsi_campaign(&weak_octet).is_promoted());

    let mut holdout_mismatch = clean_subtractive_campaign_input();
    holdout_mismatch.expected_holdout_bao_root = Blake3Hex64::hash_bytes(b"different-holdout");
    assert!(
        evaluate_subtractive_rsi_campaign(&holdout_mismatch)
            .has_violation("E_RSI_HOLDOUT_ROOT_MISMATCH")
    );

    // 3. Stage-1 != Stage-2 double-bootstrap Bao divergence fails closed.
    let mut bao_div = clean_subtractive_campaign_input();
    bao_div.rsi_input.evidence.stage2_bao_root = Blake3Hex64::hash_bytes(b"stage2-diverged");
    let bao_rep = evaluate_subtractive_rsi_campaign(&bao_div);
    assert!(!bao_rep.is_promoted());
    assert!(bao_rep.has_reason_containing("stage1 != stage2"));

    // 4. Synthetic repeated-byte placeholder digest fails closed in every digest slot.
    let placeholder = synthetic_placeholder_digest("a")?;
    let mut ph_holdout = clean_subtractive_campaign_input();
    ph_holdout.rsi_input.evidence.sealed_holdout_bao_root = placeholder;
    ph_holdout.expected_holdout_bao_root = placeholder;
    assert!(
        evaluate_subtractive_rsi_campaign(&ph_holdout).has_violation("E_RSI_PLACEHOLDER_DIGEST")
    );

    let mut ph_fp = clean_subtractive_campaign_input();
    ph_fp.rsi_input.ouroboros.incident_fingerprint = synthetic_placeholder_digest("0")?;
    assert!(evaluate_subtractive_rsi_campaign(&ph_fp).has_violation("E_RSI_PLACEHOLDER_DIGEST"));

    // 5. Missing non_claims, unverified OuroborosWorkflow contract, or non-zero CVEs fail closed.
    let mut no_nc = clean_subtractive_campaign_input();
    no_nc.non_claims = vec!["   ".to_owned()];
    assert!(evaluate_subtractive_rsi_campaign(&no_nc).has_violation("E_RSI_MISSING_NON_CLAIMS"));

    let mut unverified_contract = clean_subtractive_campaign_input();
    unverified_contract.ouroboros_contract_verified = false;
    assert!(
        evaluate_subtractive_rsi_campaign(&unverified_contract)
            .has_violation("E_RSI_OUROBOROS_CONTRACT_UNVERIFIED")
    );

    let mut cve_hit = clean_subtractive_campaign_input();
    cve_hit.cve_count = 1;
    assert!(
        evaluate_subtractive_rsi_campaign(&cve_hit).has_violation("E_RSI_FINDINGS_OR_CVES_NONZERO")
    );
    Ok(())
}

#[test]
fn negative_deny_tampered_rsi_campaign_workflow_and_sim_output_fail_closed() {
    let valid_wf = "\
let prelude = import \"./pre-commit-prelude.ncl\" in
let contracts = import \"../contracts/ouroboros-contracts.ncl\" in
{
  nodes = [
    prelude.root_shell_node 1 \"mneme-architecture-check\" 0 180,
    prelude.shell_node 5 \"rsi-anti-goodhart-gate\" 780 180,
    prelude.route_node 6 \"route-rsi-promoted\" 1040 180 \"promoted\",
  ],
  configs = [
    prelude.shell_cfg 1 60 \"mneme check docs/architecture.mneme --strict --json\",
    prelude.shell_cfg 3 60 \"cairn validate --root .\",
    prelude.shell_cfg 5 60 \"nu scripts/cairn_self_build.nu live-gate rsi-gate\",
    prelude.cond_cfg 6 \"promoted\" \"json_eq:/promoted=true\",
    prelude.shell_cfg 7 60 \"kiln2 triad-status\",
  ],
} | contracts.OuroborosWorkflow
";
    assert!(check_rsi_campaign_workflow_invariants(valid_wf).is_ok());
    assert!(
        check_rsi_campaign_workflow_invariants(
            &valid_wf.replace("| contracts.OuroborosWorkflow", "")
        )
        .is_err()
    );
    let host_leak = format!("{valid_wf}\n# {}\n", concat!("/", "home", "/operator/leak"));
    assert!(check_rsi_campaign_workflow_invariants(&host_leak).is_err());

    assert!(check_ouroboros_contracts_invariants("OuroborosWorkflow = {}").is_err());
    assert!(
        check_lattice_sim_all_branches_output(
            "kiln2-rsi-campaign",
            "Workflow 'kiln2-rsi-campaign' simulation: scenarios=1, completed=1, deadlocked=1, branches=1/1 (100%)",
        )
        .is_err()
    );
    assert!(
        check_lattice_sim_all_branches_output(
            "kiln2-rsi-campaign",
            "Workflow 'kiln2-rsi-campaign' simulation: scenarios=2, completed=1, deadlocked=0, branches=1/2 (50%)",
        )
        .is_err()
    );
}
