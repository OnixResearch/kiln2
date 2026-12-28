#![forbid(unsafe_code)]

//! Bao 16 KiB verified-streaming, Mantle CA Store + Aspen lease-pin, Cairn Day-0 governance,
//! `differential-execution-core` pairwise determinism, and negative-DENY tampering tests.

use std::error::Error;
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, Attribution, CanonicalValue, CaseDraft, ComparisonVerdict, ExecutionCase,
    Identity, IndependenceError, MismatchPath, MismatchSurface, NormalizedObservation,
    ObservationBounds, ObservationProfiles, OptionalOutcome, OracleClassification, OracleFixture,
    OracleReport, ResourceOutcome, SemanticEvent, admit_case, admit_independent_backends,
    admit_observation, classify_with_oracle, compare_pairwise,
};
use kiln_conformance::{check_bao_cas_and_cairn_mantle_invariants, check_cairn_spec_invariants};
use kiln_domain::{
    BAO_CAS_PLAN_SCHEMA, BAO_CHUNK_BYTES, BaoCasError, BaoCasObjectSpec, BaoCasPlan,
    BaoRangeRequest, Blake3Hex64, DEFAULT_ASPEN_LEASE_TTL_SECS, MAX_ASPEN_LEASE_TTL_SECS,
    MAX_BAO_ARTIFACT_BYTES, MAX_BAO_PLAN_CHUNKS, StorePath, plan_bao_cas_object,
    validate_bao_range_pull,
};
use serde::Serialize;

type TestResult = Result<(), Box<dyn Error>>;

const BACKEND_BAO_A: &str = "backend.bao-cas-planner-a.v1";
const ADAPTER_BAO_A: &str = "adapter.bao-cas-planner-a.v1";
const BACKEND_BAO_B: &str = "backend.bao-cas-planner-b.v1";
const ADAPTER_BAO_B: &str = "adapter.bao-cas-planner-b.v1";
const BACKEND_ORACLE: &str = "backend.bao-cas-planner-oracle.v1";
const ADAPTER_ORACLE: &str = "adapter.bao-cas-planner-oracle.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(domain, parts).map_err(err_box)
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    derive_id(b"kiln2.bao-cas-conformance.tag.v1", &[tag.as_bytes()])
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
            b"kiln2.bao-cas-conformance.payload.v1",
            &[payload.as_bytes()],
        )?,
    })
}

fn default_bounds() -> Result<ObservationBounds, Box<dyn Error>> {
    ObservationBounds::new(64, 65_536, 32).map_err(err_box)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedBaoPlanCorpus {
    plans: Vec<BaoCasPlan>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BaoPlanTamper {
    None,
    TamperPlanDigest,
    TamperChunkBytes,
    TamperEventOnly,
}

fn sample_mantle_store_path() -> Result<StorePath, Box<dyn Error>> {
    Ok(StorePath::parse(
        "/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-cas",
    )?)
}

fn bao_plan_corpus() -> Result<Vec<(BaoCasObjectSpec, &'static str)>, Box<dyn Error>> {
    let store_path = sample_mantle_store_path()?;
    Ok(vec![
        (
            BaoCasObjectSpec {
                bao_root: Blake3Hex64::hash_bytes(b"bao-corpus-single-chunk"),
                total_bytes: BAO_CHUNK_BYTES,
                mantle_store_path: Some(store_path.clone()),
                aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
                require_signed_pull: true,
            },
            "blob-ticket-single",
        ),
        (
            BaoCasObjectSpec {
                bao_root: Blake3Hex64::hash_bytes(b"bao-corpus-three-chunks"),
                total_bytes: BAO_CHUNK_BYTES * 2 + 512,
                mantle_store_path: Some(store_path),
                aspen_lease_ttl_secs: 3_600,
                require_signed_pull: true,
            },
            "blob-ticket-three",
        ),
        (
            BaoCasObjectSpec {
                bao_root: Blake3Hex64::hash_bytes(b"bao-corpus-unsigned-local"),
                total_bytes: 1,
                mantle_store_path: None,
                aspen_lease_ttl_secs: MAX_ASPEN_LEASE_TTL_SECS,
                require_signed_pull: false,
            },
            "blob-ticket-local",
        ),
    ])
}

fn admit_bao_case() -> Result<ExecutionCase, Box<dyn Error>> {
    admit_case(CaseDraft {
        program: Some(tag_id("program.bao-cas.plan-object.v1")?),
        arguments: Some(tag_id("args.3-object-bao-corpus.v1")?),
        initial_state: Some(tag_id("state.stateless-bao-planner.v1")?),
        effects: Some(tag_id("effects.pure-deterministic-bao-cas.v1")?),
        backend_cohort: Some(tag_id("cohort.bao-planner-a-vs-b.v1")?),
        runtime_cohort: Some(tag_id("runtime.no-io-inproc.v1")?),
        resources: Some(tag_id("resources.bounded-64k.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.bao-cas-plan.v1")?),
        normalization: Some(tag_id("normalization.canonical-json-plans.v1")?),
    })
    .map_err(err_box)
}

fn evaluate_bao_corpus_observation(
    case: &ExecutionCase,
    corpus: &[(BaoCasObjectSpec, &'static str)],
    backend_tag: &str,
    adapter_tag: &str,
    metadata_tags: &[&str],
    tamper: BaoPlanTamper,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut plans = Vec::with_capacity(corpus.len());
    let mut events = Vec::with_capacity(corpus.len());

    for (idx, (spec, source)) in corpus.iter().enumerate() {
        let mut plan = plan_bao_cas_object(spec, source)?;
        if idx == 1 {
            match tamper {
                BaoPlanTamper::None | BaoPlanTamper::TamperEventOnly => {}
                BaoPlanTamper::TamperPlanDigest => {
                    plan.plan_digest = Blake3Hex64::hash_bytes(b"tampered-bao-plan-digest");
                }
                BaoPlanTamper::TamperChunkBytes => {
                    plan.chunk_bytes = 4_096;
                }
            }
        }
        let event_payload = if idx == 1 && tamper == BaoPlanTamper::TamperEventOnly {
            format!("{}:{}:tampered-event", plan.bao_root, plan.chunk_count)
        } else {
            format!(
                "{}:{}:{}",
                plan.bao_root, plan.chunk_count, plan.plan_digest
            )
        };
        events.push(make_event("bao_cas", "plan_object", &event_payload)?);
        plans.push(plan);
    }

    let payload = NormalizedBaoPlanCorpus { plans };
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
            schema: tag_id("schema.bao-cas-plans.v1")?,
            bytes: value_bytes.clone(),
        },
        events,
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: derive_id(b"kiln2.bao-cas-conformance.final-state.v1", &[&value_bytes])?,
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
fn bao_16kib_chunk_geometry_and_argv_contracts() -> TestResult {
    assert_eq!(BAO_CHUNK_BYTES, 16_384);
    let store_path = sample_mantle_store_path()?;
    let max_chunks_u64 = u64::try_from(MAX_BAO_PLAN_CHUNKS)?;

    let cases = [
        (1_u64, 1_usize, 1_u64),
        (BAO_CHUNK_BYTES, 1, BAO_CHUNK_BYTES),
        (BAO_CHUNK_BYTES + 1, 2, 1),
        (BAO_CHUNK_BYTES * 3, 3, BAO_CHUNK_BYTES),
        (BAO_CHUNK_BYTES * 2 + 512, 3, 512),
        (
            max_chunks_u64 * BAO_CHUNK_BYTES,
            MAX_BAO_PLAN_CHUNKS,
            BAO_CHUNK_BYTES,
        ),
    ];

    for (total_bytes, expected_chunks, expected_final) in cases {
        let spec = BaoCasObjectSpec {
            bao_root: Blake3Hex64::hash_bytes(&total_bytes.to_le_bytes()),
            total_bytes,
            mantle_store_path: Some(store_path.clone()),
            aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
            require_signed_pull: true,
        };
        let plan = plan_bao_cas_object(&spec, "blob-ticket-local")?;
        assert_eq!(plan.schema, BAO_CAS_PLAN_SCHEMA);
        assert_eq!(plan.chunk_bytes, 16_384);
        assert_eq!(plan.total_bytes, total_bytes);
        assert_eq!(plan.chunk_count, expected_chunks);
        assert_eq!(plan.final_chunk_bytes, expected_final);
        assert_eq!(plan.mantle_store_path.as_ref(), Some(&store_path));
        assert_eq!(plan.aspen_lease_ttl_secs, DEFAULT_ASPEN_LEASE_TTL_SECS);
        assert!(plan.require_signed_pull);
        assert!(!plan.non_claims.is_empty());
        assert!(
            plan.lattice_cas_share_argv
                .iter()
                .any(|a| a == "--mantle-store")
        );
        assert!(
            plan.lattice_cas_share_argv
                .iter()
                .any(|a| a == "--lease-pin")
        );
        assert!(plan.lattice_cas_share_argv.iter().any(|a| a == "--sign"));
        assert!(
            plan.lattice_cas_pull_argv
                .iter()
                .any(|a| a == "--require-signed")
        );
        assert!(
            plan.lattice_cas_pull_argv
                .iter()
                .any(|a| a == &spec.bao_root.to_hex())
        );

        let json = serde_json::to_string(&plan)?;
        let decoded: BaoCasPlan = serde_json::from_str(&json)?;
        assert_eq!(decoded, plan);
    }

    let unsigned_spec = BaoCasObjectSpec {
        bao_root: Blake3Hex64::hash_bytes(b"bao-unsigned-check"),
        total_bytes: BAO_CHUNK_BYTES,
        mantle_store_path: None,
        aspen_lease_ttl_secs: 600,
        require_signed_pull: false,
    };
    let unsigned_plan = plan_bao_cas_object(&unsigned_spec, "blob-ticket-local")?;
    assert!(!unsigned_plan.require_signed_pull);
    assert!(
        !unsigned_plan
            .lattice_cas_pull_argv
            .iter()
            .any(|a| a == "--require-signed")
    );
    Ok(())
}

#[test]
fn partial_range_pull_chunk_mapping_and_fail_closed_rejections() -> TestResult {
    let total_bytes = BAO_CHUNK_BYTES * 2 + 512;
    let spec = BaoCasObjectSpec {
        bao_root: Blake3Hex64::hash_bytes(b"bao-range-mapping"),
        total_bytes,
        mantle_store_path: Some(sample_mantle_store_path()?),
        aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
        require_signed_pull: true,
    };
    let plan = plan_bao_cas_object(&spec, "blob-ticket-range")?;

    let valid_ranges = [
        (0, 1, (0, 0)),
        (0, BAO_CHUNK_BYTES, (0, 0)),
        (BAO_CHUNK_BYTES - 1, 2, (0, 1)),
        (BAO_CHUNK_BYTES - 64, 128, (0, 1)),
        (BAO_CHUNK_BYTES, BAO_CHUNK_BYTES, (1, 1)),
        (BAO_CHUNK_BYTES, BAO_CHUNK_BYTES + 1, (1, 2)),
        (0, total_bytes, (0, 2)),
        (total_bytes - 1, 1, (2, 2)),
    ];
    for (offset_bytes, length_bytes, expected) in valid_ranges {
        let chunks = validate_bao_range_pull(
            &plan,
            BaoRangeRequest {
                offset_bytes,
                length_bytes,
            },
        )?;
        assert_eq!(chunks, expected);
    }

    // Fail-closed: empty range pulls.
    for offset_bytes in [0, 100, total_bytes] {
        assert_eq!(
            validate_bao_range_pull(
                &plan,
                BaoRangeRequest {
                    offset_bytes,
                    length_bytes: 0,
                }
            ),
            Err(BaoCasError::EmptyRangePull)
        );
    }

    // Fail-closed: out-of-bounds and u64 arithmetic overflow pulls.
    let oob_and_overflow = [
        (total_bytes, 1),
        (total_bytes - 1, 2),
        (0, total_bytes + 1),
        (u64::MAX, 1),
        (u64::MAX - 15, 32),
    ];
    for (offset_bytes, length_bytes) in oob_and_overflow {
        assert_eq!(
            validate_bao_range_pull(
                &plan,
                BaoRangeRequest {
                    offset_bytes,
                    length_bytes,
                }
            ),
            Err(BaoCasError::RangeOutOfBounds {
                offset: offset_bytes,
                len: length_bytes,
                total: total_bytes,
            })
        );
    }
    Ok(())
}

#[test]
fn plan_bao_cas_object_fail_closed_on_invalid_store_ttl_bytes_and_source() -> TestResult {
    let nix_path = StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-legacy")?;
    let base = BaoCasObjectSpec {
        bao_root: Blake3Hex64::hash_bytes(b"bao-fail-closed"),
        total_bytes: BAO_CHUNK_BYTES,
        mantle_store_path: Some(sample_mantle_store_path()?),
        aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
        require_signed_pull: true,
    };

    let bad_store = BaoCasObjectSpec {
        mantle_store_path: Some(nix_path),
        ..base.clone()
    };
    assert_eq!(
        plan_bao_cas_object(&bad_store, "blob-1"),
        Err(BaoCasError::NonMantleStorePath)
    );

    let zero_ttl = BaoCasObjectSpec {
        aspen_lease_ttl_secs: 0,
        ..base.clone()
    };
    assert_eq!(
        plan_bao_cas_object(&zero_ttl, "blob-1"),
        Err(BaoCasError::InvalidLeaseTtl { ttl_secs: 0 })
    );

    let excessive_ttl = BaoCasObjectSpec {
        aspen_lease_ttl_secs: MAX_ASPEN_LEASE_TTL_SECS + 1,
        ..base.clone()
    };
    assert_eq!(
        plan_bao_cas_object(&excessive_ttl, "blob-1"),
        Err(BaoCasError::InvalidLeaseTtl {
            ttl_secs: MAX_ASPEN_LEASE_TTL_SECS + 1,
        })
    );

    let max_chunks_u64 = u64::try_from(MAX_BAO_PLAN_CHUNKS)?;
    for invalid_bytes in [
        0_u64,
        max_chunks_u64 * BAO_CHUNK_BYTES + 1,
        MAX_BAO_ARTIFACT_BYTES + 1,
    ] {
        let bad_bytes = BaoCasObjectSpec {
            total_bytes: invalid_bytes,
            ..base.clone()
        };
        assert!(matches!(
            plan_bao_cas_object(&bad_bytes, "blob-1"),
            Err(BaoCasError::InvalidGeometry(_))
        ));
    }

    for bad_source in ["", "   ", "blob\nticket", "blob\0ticket", "\t\r"] {
        assert_eq!(
            plan_bao_cas_object(&base, bad_source),
            Err(BaoCasError::InvalidPullSource)
        );
    }
    Ok(())
}

#[test]
fn plan_digest_is_deterministic_under_differential_pairwise_comparison() -> TestResult {
    let case = admit_bao_case()?;
    let corpus = bao_plan_corpus()?;

    let eval_a = evaluate_bao_corpus_observation(
        &case,
        &corpus,
        BACKEND_BAO_A,
        ADAPTER_BAO_A,
        &["surface.bao-cas", "law.chunk-16kib"],
        BaoPlanTamper::None,
    )?;
    let eval_b = evaluate_bao_corpus_observation(
        &case,
        &corpus,
        BACKEND_BAO_B,
        ADAPTER_BAO_B,
        &["law.chunk-16kib", "surface.bao-cas"],
        BaoPlanTamper::None,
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

    // Distinct inputs MUST yield distinct plan_digests.
    let base = BaoCasObjectSpec {
        bao_root: Blake3Hex64::hash_bytes(b"bao-digest-sensitivity"),
        total_bytes: BAO_CHUNK_BYTES * 2,
        mantle_store_path: None,
        aspen_lease_ttl_secs: DEFAULT_ASPEN_LEASE_TTL_SECS,
        require_signed_pull: true,
    };
    let p_base = plan_bao_cas_object(&base, "blob-a")?;
    let p_same = plan_bao_cas_object(&base, "blob-a")?;
    assert_eq!(p_base.plan_digest, p_same.plan_digest);

    let p_diff_root = plan_bao_cas_object(
        &BaoCasObjectSpec {
            bao_root: Blake3Hex64::hash_bytes(b"bao-digest-sensitivity-2"),
            ..base.clone()
        },
        "blob-a",
    )?;
    let p_diff_len = plan_bao_cas_object(
        &BaoCasObjectSpec {
            total_bytes: BAO_CHUNK_BYTES * 2 + 1,
            ..base.clone()
        },
        "blob-a",
    )?;
    let p_diff_ttl = plan_bao_cas_object(
        &BaoCasObjectSpec {
            aspen_lease_ttl_secs: 60,
            ..base.clone()
        },
        "blob-a",
    )?;
    let p_diff_sign = plan_bao_cas_object(
        &BaoCasObjectSpec {
            require_signed_pull: false,
            ..base
        },
        "blob-a",
    )?;
    assert_ne!(p_base.plan_digest, p_diff_root.plan_digest);
    assert_ne!(p_base.plan_digest, p_diff_len.plan_digest);
    assert_ne!(p_base.plan_digest, p_diff_ttl.plan_digest);
    assert_ne!(p_base.plan_digest, p_diff_sign.plan_digest);
    Ok(())
}

#[test]
fn negative_deny_tampered_bao_plan_digest_geometry_and_events_trigger_divergence() -> TestResult {
    let case = admit_bao_case()?;
    let corpus = bao_plan_corpus()?;
    let baseline = evaluate_bao_corpus_observation(
        &case,
        &corpus,
        BACKEND_BAO_B,
        ADAPTER_BAO_B,
        &["law.chunk-16kib", "surface.bao-cas"],
        BaoPlanTamper::None,
    )?;
    let fixture = build_oracle_fixture(&case, &baseline)?;

    // Negative-DENY 1: Tampering plan_digest triggers ValueBytes mismatch.
    let tampered_digest = evaluate_bao_corpus_observation(
        &case,
        &corpus,
        BACKEND_BAO_A,
        ADAPTER_BAO_A,
        &["surface.bao-cas", "law.chunk-16kib"],
        BaoPlanTamper::TamperPlanDigest,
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
    let digest_oracle =
        classify_with_oracle(&tampered_digest, &baseline, &fixture).map_err(err_box)?;
    assert_eq!(
        digest_oracle,
        OracleReport {
            left: OracleClassification::Mismatch,
            right: OracleClassification::ExactMatch,
        }
    );

    // Negative-DENY 2: Tampering 16 KiB chunk_bytes triggers ValueBytes mismatch.
    let tampered_chunk = evaluate_bao_corpus_observation(
        &case,
        &corpus,
        BACKEND_BAO_A,
        ADAPTER_BAO_A,
        &["surface.bao-cas", "law.chunk-16kib"],
        BaoPlanTamper::TamperChunkBytes,
    )?;
    let chunk_report = compare_pairwise(&tampered_chunk, &baseline);
    assert_eq!(chunk_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        chunk_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );

    // Negative-DENY 3: Tampering event payload at index 1 triggers EventPayload mismatch.
    let tampered_event = evaluate_bao_corpus_observation(
        &case,
        &corpus,
        BACKEND_BAO_A,
        ADAPTER_BAO_A,
        &["surface.bao-cas", "law.chunk-16kib"],
        BaoPlanTamper::TamperEventOnly,
    )?;
    let event_report = compare_pairwise(&tampered_event, &baseline);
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
fn negative_deny_tampered_bao_cas_and_cairn_mantle_and_spec_invariants_fail_closed() {
    let valid_mantle = "\
{
  ca_store = {
    bao_chunk_bytes = 16384,
    bao_verified_streaming = true,
    ca_store_required = true,
    aspen_lease_pin_required = true,
  },
  cairn_governance = {
    cairn_native = true,
    specs_dir = \".cairn/specs\",
    require_zero_validate_findings = true,
  },
}
";
    assert!(check_bao_cas_and_cairn_mantle_invariants(valid_mantle).is_ok());

    let tampered_mantles = [
        valid_mantle.replace("bao_chunk_bytes = 16384", "bao_chunk_bytes = 4096"),
        valid_mantle.replace(
            "bao_verified_streaming = true",
            "bao_verified_streaming = false",
        ),
        valid_mantle.replace("ca_store_required = true", "ca_store_required = false"),
        valid_mantle.replace(
            "aspen_lease_pin_required = true",
            "aspen_lease_pin_required = false",
        ),
        valid_mantle.replace("cairn_native = true", "cairn_native = false"),
        valid_mantle.replace("specs_dir = \".cairn/specs\"", "specs_dir = \"docs/specs\""),
        valid_mantle.replace(
            "require_zero_validate_findings = true",
            "require_zero_validate_findings = false",
        ),
        "{ ca_store = { bao_chunk_bytes = 16384 } }".to_owned(),
    ];
    for tampered in &tampered_mantles {
        assert!(
            check_bao_cas_and_cairn_mantle_invariants(tampered).is_err(),
            "expected tampered mantle.ncl Bao/CAS+Cairn config to fail closed:\n{tampered}"
        );
    }

    let valid_spec = "\
# Bao CAS Spec

### Requirement: 16 KiB Bao Chunk Geometry
Every CA store object MUST use 16384-byte Bao chunks.

#### Scenario: Valid 48 KiB object
- GIVEN a 49152-byte artifact
- THEN chunk_count is 3
";
    assert!(check_cairn_spec_invariants(".cairn/specs/bao-cas/spec.md", valid_spec).is_ok());
    assert!(check_cairn_spec_invariants(".cairn/specs/bao-cas/spec.md", "").is_err());
    assert!(
        check_cairn_spec_invariants(
            ".cairn/specs/bao-cas/spec.md",
            "# Spec\n#### Scenario: Missing requirement\n"
        )
        .is_err()
    );
    assert!(
        check_cairn_spec_invariants(
            ".cairn/specs/bao-cas/spec.md",
            "# Spec\n### Requirement: Missing scenario\n"
        )
        .is_err()
    );
}
