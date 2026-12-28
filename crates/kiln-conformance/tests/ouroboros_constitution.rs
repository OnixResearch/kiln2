#![forbid(unsafe_code)]

//! Constitutional brakes, negative-DENY, and `differential-execution-core` pairwise determinism
//! conformance suite for Ouroboros self-hosting and self-healing of `OnixResearch/kiln2`.

use std::error::Error;
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, Attribution, CanonicalValue, CaseDraft, ComparisonVerdict, ExecutionCase,
    Identity, IndependenceError, MismatchPath, MismatchSurface, NormalizedObservation,
    ObservationBounds, ObservationProfiles, OptionalOutcome, OracleClassification, OracleFixture,
    OracleReport, ResourceOutcome, SemanticEvent, admit_case, admit_independent_backends,
    admit_observation, classify_with_oracle, compare_pairwise,
};
use kiln_domain::{
    Blake3Hex64, CONSTITUTIONAL_TCB_FILES, CONSTITUTIONAL_TCB_PREFIXES,
    MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT, OUROBOROS_CHANNEL_PREFIX,
    OUROBOROS_CONSTITUTION_SCHEMA, OuroborosCandidate, OuroborosDecision, OuroborosError,
    OuroborosVerdict, TcbApprovalAttestation, evaluate_ouroboros_proposal,
    is_constitutional_tcb_path,
};
use serde::Serialize;

type TestResult = Result<(), Box<dyn Error>>;

const BACKEND_EVAL_A: &str = "backend.ouroboros-constitution-eval-a.v1";
const ADAPTER_EVAL_A: &str = "adapter.ouroboros-constitution-eval-a.v1";
const BACKEND_EVAL_B: &str = "backend.ouroboros-constitution-eval-b.v1";
const ADAPTER_EVAL_B: &str = "adapter.ouroboros-constitution-eval-b.v1";
const BACKEND_ORACLE: &str = "backend.ouroboros-constitution-oracle.v1";
const ADAPTER_ORACLE: &str = "adapter.ouroboros-constitution-oracle.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(domain, parts).map_err(err_box)
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    derive_id(b"kiln2.ouroboros-conformance.tag.v1", &[tag.as_bytes()])
}

fn make_event(
    class: &str,
    operation: &str,
    payload: &str,
) -> Result<SemanticEvent, Box<dyn Error>> {
    Ok(SemanticEvent {
        class: tag_id(class)?,
        operation: tag_id(operation)?,
        payload: derive_id(
            b"kiln2.ouroboros-conformance.payload.v1",
            &[payload.as_bytes()],
        )?,
    })
}

fn default_bounds() -> Result<ObservationBounds, Box<dyn Error>> {
    ObservationBounds::new(64, 65_536, 32).map_err(err_box)
}

fn clean_candidate() -> OuroborosCandidate {
    OuroborosCandidate {
        incident_fingerprint: Blake3Hex64::hash_bytes(b"ouroboros-incident-001"),
        channel_name: format!("{OUROBOROS_CHANNEL_PREFIX}fix-projection-order"),
        trusted_verifier_gen: Blake3Hex64::hash_bytes(b"kiln2-trusted-gen-1"),
        candidate_gen: Blake3Hex64::hash_bytes(b"kiln2-candidate-gen-2"),
        changed_files: vec!["crates/kiln-projections/src/views.rs".to_owned()],
        prior_attempts: 0,
        differential_parity_passed: true,
        rising_tide_promoted: true,
        tcb_approval: TcbApprovalAttestation::None,
    }
}

fn decision_tag(decision: &OuroborosDecision) -> &'static str {
    match decision {
        OuroborosDecision::AutonomousMergeAdmitted => "autonomous_merge_admitted",
        OuroborosDecision::HumanApprovalRequired { .. } => "human_approval_required",
        OuroborosDecision::CircuitOpenEscalation { .. } => "circuit_open_escalation",
        OuroborosDecision::Rejected { .. } => "rejected",
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedConstitutionCorpus {
    verdicts: Vec<OuroborosVerdict>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EvaluationTamper {
    None,
    TamperDecisionPayload,
    TamperVerdictDigest,
    TamperEventOnly,
}

fn constitution_corpus() -> Vec<OuroborosCandidate> {
    let admitted_clean = clean_candidate();

    let mut admitted_tcb_with_ban5 = clean_candidate();
    admitted_tcb_with_ban5.channel_name = format!("{OUROBOROS_CHANNEL_PREFIX}tcb-hardening");
    admitted_tcb_with_ban5.changed_files = vec!["deny.toml".to_owned()];
    admitted_tcb_with_ban5.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;

    let mut frozen_human_only = clean_candidate();
    frozen_human_only.channel_name = format!("{OUROBOROS_CHANNEL_PREFIX}tcb-human-only");
    frozen_human_only.changed_files = vec!["crates/kiln-domain/src/ouroboros.rs".to_owned()];
    frozen_human_only.tcb_approval = TcbApprovalAttestation::HumanOnly;

    let mut circuit_open = clean_candidate();
    circuit_open.channel_name = format!("{OUROBOROS_CHANNEL_PREFIX}retry-loop");
    circuit_open.prior_attempts = MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT;

    let mut self_attest_and_bad_channel = clean_candidate();
    "main".clone_into(&mut self_attest_and_bad_channel.channel_name);
    self_attest_and_bad_channel.candidate_gen = self_attest_and_bad_channel.trusted_verifier_gen;

    let mut parity_and_rising_tide_failed = clean_candidate();
    parity_and_rising_tide_failed.channel_name = format!("{OUROBOROS_CHANNEL_PREFIX}failed-gates");
    parity_and_rising_tide_failed.differential_parity_passed = false;
    parity_and_rising_tide_failed.rising_tide_promoted = false;

    vec![
        admitted_clean,
        admitted_tcb_with_ban5,
        frozen_human_only,
        circuit_open,
        self_attest_and_bad_channel,
        parity_and_rising_tide_failed,
    ]
}

fn admit_constitution_case() -> Result<ExecutionCase, Box<dyn Error>> {
    admit_case(CaseDraft {
        program: Some(tag_id("program.ouroboros.constitutional-gate.v1")?),
        arguments: Some(tag_id("args.6-candidate-constitutional-corpus.v1")?),
        initial_state: Some(tag_id("state.stateless-constitution.v1")?),
        effects: Some(tag_id("effects.pure-deterministic-constitution.v1")?),
        backend_cohort: Some(tag_id("cohort.ouroboros-eval-a-vs-b.v1")?),
        runtime_cohort: Some(tag_id("runtime.no-io-inproc.v1")?),
        resources: Some(tag_id("resources.bounded-64k.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.ouroboros-verdict.v1")?),
        normalization: Some(tag_id("normalization.canonical-json-verdicts.v1")?),
    })
    .map_err(err_box)
}

fn evaluate_corpus_observation(
    case: &ExecutionCase,
    corpus: &[OuroborosCandidate],
    backend_tag: &str,
    adapter_tag: &str,
    metadata_tags: &[&str],
    tamper: EvaluationTamper,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut verdicts = Vec::with_capacity(corpus.len());
    let mut events = Vec::with_capacity(corpus.len());

    for (idx, candidate) in corpus.iter().enumerate() {
        let mut verdict = evaluate_ouroboros_proposal(candidate)?;
        if idx == 2 {
            match tamper {
                EvaluationTamper::None | EvaluationTamper::TamperEventOnly => {}
                EvaluationTamper::TamperDecisionPayload => {
                    verdict.decision = OuroborosDecision::AutonomousMergeAdmitted;
                }
                EvaluationTamper::TamperVerdictDigest => {
                    verdict.verdict_digest = Blake3Hex64::hash_bytes(b"tampered-verdict-digest");
                }
            }
        }
        let event_payload = if idx == 2 && tamper == EvaluationTamper::TamperEventOnly {
            format!(
                "{}:{}:tampered-event-digest",
                verdict.channel_name,
                decision_tag(&verdict.decision)
            )
        } else {
            format!(
                "{}:{}:{}",
                verdict.channel_name,
                decision_tag(&verdict.decision),
                verdict.verdict_digest
            )
        };
        events.push(make_event(
            "ouroboros_constitution",
            "evaluate_proposal",
            &event_payload,
        )?);
        verdicts.push(verdict);
    }

    let payload = NormalizedConstitutionCorpus { verdicts };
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
            schema: tag_id("schema.ouroboros-constitution-verdicts.v1")?,
            bytes: value_bytes.clone(),
        },
        events,
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: derive_id(
            b"kiln2.ouroboros-conformance.final-state.v1",
            &[&value_bytes],
        )?,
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

fn assert_tcb_path_is_frozen_until_human_and_ban5(path: &str) -> TestResult {
    assert!(
        is_constitutional_tcb_path(path),
        "expected `{path}` to be classified inside Constitutional TCB"
    );

    let mut cand = clean_candidate();
    cand.changed_files = vec![path.to_owned()];

    cand.tcb_approval = TcbApprovalAttestation::None;
    let none_verdict = evaluate_ouroboros_proposal(&cand)?;
    assert!(!none_verdict.decision.is_autonomous_admitted());
    assert_eq!(
        none_verdict.decision,
        OuroborosDecision::HumanApprovalRequired {
            tcb_paths: vec![path.to_owned()],
        },
        "TCB path `{path}` MUST fail closed with HumanApprovalRequired under None"
    );

    cand.tcb_approval = TcbApprovalAttestation::HumanOnly;
    let human_only_verdict = evaluate_ouroboros_proposal(&cand)?;
    assert!(!human_only_verdict.decision.is_autonomous_admitted());
    assert_eq!(
        human_only_verdict.decision,
        OuroborosDecision::HumanApprovalRequired {
            tcb_paths: vec![path.to_owned()],
        },
        "TCB path `{path}` MUST still fail closed under HumanOnly without Ban 5 negative-DENY"
    );

    cand.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;
    let approved_verdict = evaluate_ouroboros_proposal(&cand)?;
    assert_eq!(
        approved_verdict.decision,
        OuroborosDecision::AutonomousMergeAdmitted,
        "TCB path `{path}` should admit when both external human approval and Ban 5 negative-DENY are supplied"
    );
    assert!(approved_verdict.decision.is_autonomous_admitted());
    Ok(())
}

#[test]
fn every_constitutional_tcb_file_and_prefix_plus_variants_is_frozen_fail_closed() -> TestResult {
    // Every exact frozen file plus `./` prefix and `../` traversal variants.
    for file in CONSTITUTIONAL_TCB_FILES {
        assert_tcb_path_is_frozen_until_human_and_ban5(file)?;
        assert_tcb_path_is_frozen_until_human_and_ban5(&format!("./{file}"))?;
        assert_tcb_path_is_frozen_until_human_and_ban5(&format!("../{file}"))?;
    }

    // Every frozen TCB directory prefix plus `./` and `../` traversal variants.
    for prefix in CONSTITUTIONAL_TCB_PREFIXES {
        assert_tcb_path_is_frozen_until_human_and_ban5(&format!("{prefix}probe.rs"))?;
        assert_tcb_path_is_frozen_until_human_and_ban5(&format!("./{prefix}nested/probe.rs"))?;
        assert_tcb_path_is_frozen_until_human_and_ban5(&format!("../{prefix}probe.rs"))?;
    }

    // Traversal, absolute, backslash, and blank paths all fail closed into the TCB freeze.
    for escape_path in [
        "../outside.rs",
        "crates/../deny.toml",
        "/abs/path/forbidden.rs",
        "crates\\kiln-domain\\src\\ouroboros.rs",
        "",
        "   ",
    ] {
        assert_tcb_path_is_frozen_until_human_and_ban5(escape_path)?;
    }

    // Mixed non-TCB + duplicate TCB paths report sorted deduplicated frozen paths only.
    let mut mixed = clean_candidate();
    mixed.changed_files = vec![
        "crates/kiln-projections/src/views.rs".to_owned(),
        "workflows/pre-commit.ncl".to_owned(),
        "deny.toml".to_owned(),
        "deny.toml".to_owned(),
    ];
    let mixed_verdict = evaluate_ouroboros_proposal(&mixed)?;
    assert_eq!(
        mixed_verdict.decision,
        OuroborosDecision::HumanApprovalRequired {
            tcb_paths: vec![
                "deny.toml".to_owned(),
                "workflows/pre-commit.ncl".to_owned(),
            ],
        }
    );

    // Positive control: clean non-TCB file admits autonomously without TCB attestation.
    assert!(!is_constitutional_tcb_path(
        "crates/kiln-projections/src/views.rs"
    ));
    let clean_verdict = evaluate_ouroboros_proposal(&clean_candidate())?;
    assert_eq!(clean_verdict.schema, OUROBOROS_CONSTITUTION_SCHEMA);
    assert!(clean_verdict.decision.is_autonomous_admitted());
    assert!(!clean_verdict.non_claims.is_empty());
    Ok(())
}

#[test]
fn human_only_attestation_still_fails_closed_on_tcb_edits() -> TestResult {
    assert!(!TcbApprovalAttestation::None.satisfies_tcb_freeze());
    assert!(!TcbApprovalAttestation::HumanOnly.satisfies_tcb_freeze());
    assert!(TcbApprovalAttestation::HumanWithBan5NegativeDeny.satisfies_tcb_freeze());

    for tcb_path in [
        "deny.toml",
        "crates/kiln-domain/src/ouroboros.rs",
        "crates/kiln-conformance/tests/ouroboros_constitution.rs",
        "checks/octet-anti-theater/test.nu",
        "verification/vermilion/ClaimExclusivity.lean",
    ] {
        let mut cand = clean_candidate();
        cand.changed_files = vec![tcb_path.to_owned()];
        cand.tcb_approval = TcbApprovalAttestation::HumanOnly;

        let verdict = evaluate_ouroboros_proposal(&cand)?;
        assert!(!verdict.decision.is_autonomous_admitted());
        assert_eq!(
            verdict.decision,
            OuroborosDecision::HumanApprovalRequired {
                tcb_paths: vec![tcb_path.to_owned()],
            }
        );
    }
    Ok(())
}

#[test]
fn previous_generation_verifier_law_rejects_self_attestation() -> TestResult {
    let mut self_attested = clean_candidate();
    self_attested.candidate_gen = self_attested.trusted_verifier_gen;
    self_attested.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;

    let verdict = evaluate_ouroboros_proposal(&self_attested)?;
    assert!(!verdict.decision.is_autonomous_admitted());
    match verdict.decision {
        OuroborosDecision::Rejected { reasons } => {
            assert_eq!(reasons.len(), 1);
            assert!(
                reasons
                    .iter()
                    .any(|r| r.contains("previous-generation verifier law")),
                "expected previous-generation verifier law reason, got {reasons:?}"
            );
        }
        other => {
            return Err(format!("expected Rejected for self-attestation, got {other:?}").into());
        }
    }
    Ok(())
}

#[test]
fn channel_isolation_rejects_main_empty_and_non_ouroboros_channels() -> TestResult {
    for bad_channel in [
        "main",
        " main ",
        "ouroboros/",
        "ouroboros/   ",
        "ouroboros/main",
        "feature/fix",
        "release/v1",
        "ouroboros",
    ] {
        let mut cand = clean_candidate();
        cand.channel_name = bad_channel.to_owned();
        cand.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;

        let verdict = evaluate_ouroboros_proposal(&cand)?;
        assert!(
            !verdict.decision.is_autonomous_admitted(),
            "channel `{bad_channel}` MUST fail closed"
        );
        match verdict.decision {
            OuroborosDecision::Rejected { reasons } => {
                assert!(
                    reasons.iter().any(|r| r.contains(OUROBOROS_CHANNEL_PREFIX)),
                    "expected channel isolation reason for `{bad_channel}`, got {reasons:?}"
                );
            }
            other => {
                return Err(format!(
                    "expected Rejected for channel `{bad_channel}`, got {other:?}"
                )
                .into());
            }
        }
    }

    for empty_channel in ["", "   \t\n "] {
        let mut cand = clean_candidate();
        cand.channel_name = empty_channel.to_owned();
        assert_eq!(
            evaluate_ouroboros_proposal(&cand),
            Err(OuroborosError::EmptyChannel)
        );
    }

    let mut no_files = clean_candidate();
    no_files.changed_files.clear();
    assert_eq!(
        evaluate_ouroboros_proposal(&no_files),
        Err(OuroborosError::EmptyChangedFiles)
    );
    Ok(())
}

#[test]
fn circuit_breaker_opens_at_max_autonomous_attempts_per_fingerprint() -> TestResult {
    for allowed_attempt in 0..MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT {
        let mut cand = clean_candidate();
        cand.prior_attempts = allowed_attempt;
        let verdict = evaluate_ouroboros_proposal(&cand)?;
        assert_eq!(verdict.decision, OuroborosDecision::AutonomousMergeAdmitted);
    }

    for tripped_attempt in [
        MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT,
        MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT.saturating_add(1),
        10,
        u32::MAX,
    ] {
        let mut cand = clean_candidate();
        cand.prior_attempts = tripped_attempt;
        cand.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;

        let verdict = evaluate_ouroboros_proposal(&cand)?;
        assert!(!verdict.decision.is_autonomous_admitted());
        assert_eq!(
            verdict.decision,
            OuroborosDecision::CircuitOpenEscalation {
                prior_attempts: tripped_attempt,
                max_attempts: MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT,
            }
        );
    }
    Ok(())
}

#[test]
fn differential_parity_and_rising_tide_failures_reject_autonomous_admission() -> TestResult {
    let mut parity_failed = clean_candidate();
    parity_failed.differential_parity_passed = false;
    parity_failed.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;
    let parity_verdict = evaluate_ouroboros_proposal(&parity_failed)?;
    assert!(!parity_verdict.decision.is_autonomous_admitted());
    match parity_verdict.decision {
        OuroborosDecision::Rejected { reasons } => {
            assert_eq!(reasons.len(), 1);
            assert!(
                reasons
                    .iter()
                    .any(|r| r.contains("differential shadow parity")),
                "expected differential shadow parity reason, got {reasons:?}"
            );
        }
        other => {
            return Err(format!("expected Rejected on parity failure, got {other:?}").into());
        }
    }

    let mut rising_tide_failed = clean_candidate();
    rising_tide_failed.rising_tide_promoted = false;
    rising_tide_failed.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;
    let rt_verdict = evaluate_ouroboros_proposal(&rising_tide_failed)?;
    assert!(!rt_verdict.decision.is_autonomous_admitted());
    match rt_verdict.decision {
        OuroborosDecision::Rejected { reasons } => {
            assert_eq!(reasons.len(), 1);
            assert!(
                reasons.iter().any(|r| r.contains("Rising-Tide")),
                "expected Rising-Tide reason, got {reasons:?}"
            );
        }
        other => {
            return Err(format!("expected Rejected on Rising-Tide failure, got {other:?}").into());
        }
    }

    let mut both_failed = clean_candidate();
    both_failed.differential_parity_passed = false;
    both_failed.rising_tide_promoted = false;
    let both_verdict = evaluate_ouroboros_proposal(&both_failed)?;
    match both_verdict.decision {
        OuroborosDecision::Rejected { reasons } => {
            assert_eq!(reasons.len(), 2);
        }
        other => {
            return Err(format!("expected Rejected on combined failure, got {other:?}").into());
        }
    }
    Ok(())
}

#[test]
fn pairwise_determinism_verdict_digest_and_decision_via_differential_execution_core() -> TestResult
{
    let case = admit_constitution_case()?;
    let corpus = constitution_corpus();

    let eval_a = evaluate_corpus_observation(
        &case,
        &corpus,
        BACKEND_EVAL_A,
        ADAPTER_EVAL_A,
        &["surface.ouroboros-constitution", "law.tcb-freeze"],
        EvaluationTamper::None,
    )?;
    let eval_b = evaluate_corpus_observation(
        &case,
        &corpus,
        BACKEND_EVAL_B,
        ADAPTER_EVAL_B,
        &["law.tcb-freeze", "surface.ouroboros-constitution"],
        EvaluationTamper::None,
    )?;

    // Two distinct evaluator observations MUST be admitted; single or duplicate MUST fail closed.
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

    // Byte-identical verdict_digest and decision payloads MUST yield pairwise Agreement.
    let clean_report = compare_pairwise(&eval_a, &eval_b);
    assert_eq!(clean_report.verdict, ComparisonVerdict::Agreement);
    assert_eq!(clean_report.mismatch, None);
    assert_eq!(clean_report.attribution, Attribution::Unattributed);

    let fixture = build_oracle_fixture(&case, &eval_b)?;
    let clean_oracle = classify_with_oracle(&eval_a, &eval_b, &fixture).map_err(err_box)?;
    assert_eq!(
        clean_oracle,
        OracleReport {
            left: OracleClassification::ExactMatch,
            right: OracleClassification::ExactMatch,
        }
    );
    Ok(())
}

#[test]
fn injected_constitutional_tampering_triggers_concrete_mismatch_path() -> TestResult {
    let case = admit_constitution_case()?;
    let corpus = constitution_corpus();
    let baseline = evaluate_corpus_observation(
        &case,
        &corpus,
        BACKEND_EVAL_B,
        ADAPTER_EVAL_B,
        &["law.tcb-freeze", "surface.ouroboros-constitution"],
        EvaluationTamper::None,
    )?;
    let fixture = build_oracle_fixture(&case, &baseline)?;

    // Negative-DENY 1: Tampering a decision payload MUST trigger ValueBytes MismatchPath.
    let tampered_decision = evaluate_corpus_observation(
        &case,
        &corpus,
        BACKEND_EVAL_A,
        ADAPTER_EVAL_A,
        &["surface.ouroboros-constitution", "law.tcb-freeze"],
        EvaluationTamper::TamperDecisionPayload,
    )?;
    let decision_report = compare_pairwise(&tampered_decision, &baseline);
    assert_eq!(decision_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        decision_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );
    let decision_oracle =
        classify_with_oracle(&tampered_decision, &baseline, &fixture).map_err(err_box)?;
    assert_eq!(
        decision_oracle,
        OracleReport {
            left: OracleClassification::Mismatch,
            right: OracleClassification::ExactMatch,
        }
    );

    // Negative-DENY 2: Tampering verdict_digest bytes MUST trigger ValueBytes MismatchPath.
    let tampered_digest = evaluate_corpus_observation(
        &case,
        &corpus,
        BACKEND_EVAL_A,
        ADAPTER_EVAL_A,
        &["surface.ouroboros-constitution", "law.tcb-freeze"],
        EvaluationTamper::TamperVerdictDigest,
    )?;
    let digest_report = compare_pairwise(&tampered_digest, &baseline);
    assert_eq!(digest_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        digest_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );

    // Negative-DENY 3: Tampering only event payload at index 2 MUST trigger EventPayload MismatchPath.
    let tampered_event = evaluate_corpus_observation(
        &case,
        &corpus,
        BACKEND_EVAL_A,
        ADAPTER_EVAL_A,
        &["surface.ouroboros-constitution", "law.tcb-freeze"],
        EvaluationTamper::TamperEventOnly,
    )?;
    let event_report = compare_pairwise(&tampered_event, &baseline);
    assert_eq!(event_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        event_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::EventPayload,
            index: Some(2),
        })
    );
    Ok(())
}
