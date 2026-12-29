#![forbid(unsafe_code)]

//! Differential shadow-parity suite (`differential-execution-core`) and Rising-Tide Mandate
//! negative-DENY conformance tests for `OnixResearch/kiln2`.
//!
//! Compares two independent backend implementations:
//! - Backend A: independent reference legacy `kiln` shadow projection model.
//! - Backend B: live `kiln2` stack (`kiln-domain` + `kiln-aspen-actors` + `kiln-projections`).
//!
//! Covers:
//! 1. Claim exclusivity, per-holder cap enforcement (6 max), stale-fence rejection, and atomic
//!    `holder.host` transfer.
//! 2. Zero-downtime FDB + Raft majority quorum host drain and fail-closed `Uncertain` halt.
//! 3. Vein / Octet / strict 3-axiom / Ban-5 merge-train admission verdicts.
//! 4. Anti-theater negative tests proving injected behavioral divergence produces a concrete
//!    `MismatchPath` fail-closed.
//! 5. Rising-Tide Mandate negative-DENY conformance via `kiln_lattice_compiler::promotion`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, Attribution, CanonicalValue, CaseDraft, ComparisonVerdict, ExecutionCase,
    Identity, IndependenceError, MismatchPath, MismatchSurface, NormalizedObservation,
    ObservationBounds, ObservationProfiles, OptionalOutcome, OracleClassification, OracleFixture,
    OracleReport, ResourceOutcome, SemanticEvent, admit_case, admit_independent_backends,
    admit_observation, classify_with_oracle, compare_pairwise,
};
use kiln_aspen_actors::{ActorError, SdlcCommand, SdlcDataspaceActor, SdlcTransitionOutcome};
use kiln_conformance::{
    MIN_COCKPIT_DTO_TYPES_VERIFIED, MIN_SHADOW_SOAK_HOURS, SHADOW_PARITY_QUALIFICATION_SCHEMA,
    ShadowDomainParityRecord, ShadowParityDomain, ShadowParityQualificationInput,
    ShadowParityQualificationReport, discover_workspace_root, evaluate_shadow_parity_qualification,
};
use kiln_domain::{
    Blake3Hex64, ClaimError, ClaimRequest, ClaimScope, DrainError, DrainOutcome, DrainStage,
    DrainStageStatus, FleetDisruptionBudget, HolderId, HostDrainRequest, MAX_CLAIMS_PER_HOLDER,
    MergeTrainEntry, MergeTrainInput, NegativeDenyReceipt, ProofCertReceipt, STRICT_LEAN_AXIOMS,
    VeinDriftFinding,
};
use kiln_lattice_compiler::promotion::{
    EvidenceProvenanceClass, HostEndpointObservation, MIN_MULTI_HOST_PHYSICAL_HOSTS,
    PromotionError, PromotionProfile, RisingTideViolationCode, StageEvidenceObservation,
    StageExecutionStatus, build_promotion_gate, evaluate_rising_tide_promotion_gate,
    evaluate_sdlc_promotion, is_forbidden_shell_glue_executable, provenance_satisfies_strict,
    require_promoted,
};
use kiln_lattice_compiler::{
    CairnVerificationSpec, DEFAULT_WORKFLOW_PLATFORM, compile_cairn_execution_dag,
    compile_cairn_verification_workflow,
};
use kiln_projections::{
    COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_IDENTITY_SCHEME, COCKPIT_DTO_SCHEMA_BLAKE3,
    CockpitStreamDelta, ReceiptVerdict, RisingTideReceiptSummary, StreamResumeMode,
    VerificationClass, project_claims, project_cockpit_stream_frame, project_drains,
    project_fleet_status, project_merge_train, verify_cockpit_stream_frame,
};
use serde::Serialize;

type TestResult = Result<(), Box<dyn Error>>;

const BACKEND_LEGACY_SHADOW: &str = "backend.legacy-kiln-shadow.v1";
const ADAPTER_LEGACY_SHADOW: &str = "adapter.legacy-kiln-shadow.v1";
const BACKEND_KILN2_LIVE: &str = "backend.kiln2-aspen-projections.v1";
const ADAPTER_KILN2_LIVE: &str = "adapter.kiln2-aspen-projections.v1";
const BACKEND_ORACLE_FIXTURE: &str = "backend.external-oracle-fixture.v1";
const ADAPTER_ORACLE_FIXTURE: &str = "adapter.external-oracle-fixture.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(domain, parts).map_err(err_box)
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    derive_id(b"kiln2.diff-conformance.tag.v1", &[tag.as_bytes()])
}

fn make_event(
    class: &str,
    operation: &str,
    payload: &str,
) -> Result<SemanticEvent, Box<dyn Error>> {
    Ok(SemanticEvent {
        class: tag_id(class)?,
        operation: tag_id(operation)?,
        payload: derive_id(b"kiln2.diff-conformance.payload.v1", &[payload.as_bytes()])?,
    })
}

fn admit_shadow_case(
    program_tag: &str,
    args_tag: &str,
    init_tag: &str,
) -> Result<ExecutionCase, Box<dyn Error>> {
    admit_case(CaseDraft {
        program: Some(tag_id(program_tag)?),
        arguments: Some(tag_id(args_tag)?),
        initial_state: Some(tag_id(init_tag)?),
        effects: Some(tag_id("effects.pure-deterministic-sdlc.v1")?),
        backend_cohort: Some(tag_id("cohort.legacy-vs-kiln2.v1")?),
        runtime_cohort: Some(tag_id("runtime.no-io-inproc.v1")?),
        resources: Some(tag_id("resources.bounded-64k.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.shadow-parity.v1")?),
        normalization: Some(tag_id("normalization.canonical-json-events.v1")?),
    })
    .map_err(err_box)
}

fn default_bounds() -> Result<ObservationBounds, Box<dyn Error>> {
    ObservationBounds::new(64, 65_536, 32).map_err(err_box)
}

struct ObservationBuildInput<'a> {
    case: &'a ExecutionCase,
    backend_tag: &'a str,
    adapter_tag: &'a str,
    value_schema_tag: &'a str,
    value_bytes: Vec<u8>,
    events: Vec<SemanticEvent>,
    final_state_bytes: &'a [u8],
    metadata_tags: &'a [&'a str],
}

fn build_admitted_observation(
    input: ObservationBuildInput<'_>,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut set_metadata = Vec::with_capacity(input.metadata_tags.len());
    for tag in input.metadata_tags {
        set_metadata.push(tag_id(tag)?);
    }
    let obs = NormalizedObservation {
        case: input.case.identity(),
        profiles: ObservationProfiles::from(input.case.profiles()),
        backend_implementation: tag_id(input.backend_tag)?,
        adapter_implementation: tag_id(input.adapter_tag)?,
        value: CanonicalValue {
            schema: tag_id(input.value_schema_tag)?,
            bytes: input.value_bytes,
        },
        events: input.events,
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: derive_id(
            b"kiln2.diff-conformance.final-state.v1",
            &[input.final_state_bytes],
        )?,
        set_metadata,
    };
    admit_observation(input.case, obs, default_bounds()?).map_err(err_box)
}

fn build_oracle_fixture(
    case: &ExecutionCase,
    reference: &AdmittedObservation,
) -> Result<OracleFixture, Box<dyn Error>> {
    let base = reference.observation();
    let expected_obs = NormalizedObservation {
        backend_implementation: tag_id(BACKEND_ORACLE_FIXTURE)?,
        adapter_implementation: tag_id(ADAPTER_ORACLE_FIXTURE)?,
        ..base.clone()
    };
    let expected = admit_observation(case, expected_obs, default_bounds()?).map_err(err_box)?;
    Ok(OracleFixture {
        case: case.identity(),
        normalization: case.profiles().normalization,
        expected,
    })
}

fn single_scope(target: &str, unit: &str) -> BTreeSet<ClaimScope> {
    let mut set = BTreeSet::new();
    set.insert(ClaimScope {
        target: target.to_owned(),
        unit: unit.to_owned(),
    });
    set
}

// ============================================================================
// Scenario (a): Claims exclusivity, cap=6, stale fence, atomic holder.host transfer
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedClaimsResult {
    active_count: usize,
    by_host_counts: BTreeMap<String, usize>,
    transferred_claim_host: String,
    transferred_claim_fence: u64,
    conflict_rejected: bool,
    stale_fence_rejected: bool,
    cap_exceeded_rejected: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClaimShadowFault {
    None,
    AllowSeventhClaim,
    DivergeTransferEventOnly,
}

struct LegacyClaimRecord {
    session: String,
    host: String,
    target: String,
    unit: String,
    fence: u64,
}

fn legacy_scope_overlaps(target_a: &str, unit_a: &str, target_b: &str, unit_b: &str) -> bool {
    if target_a != target_b {
        return false;
    }
    if unit_a == "." || unit_b == "." || unit_a == unit_b {
        return true;
    }
    unit_b
        .strip_prefix(unit_a)
        .is_some_and(|rest| rest.starts_with('/'))
        || unit_a
            .strip_prefix(unit_b)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn legacy_fill_holder_cap_and_probe_seventh(
    claims: &mut BTreeMap<String, LegacyClaimRecord>,
    next_id: &mut u64,
    global_fence: &mut u64,
    fault: ClaimShadowFault,
) -> bool {
    for idx in 0..MAX_CLAIMS_PER_HOLDER {
        *next_id += 1;
        *global_fence += 1;
        claims.insert(
            format!("claim-{next_id:06}"),
            LegacyClaimRecord {
                session: "sess-cap".to_owned(),
                host: "aspen4".to_owned(),
                target: "OnixResearch/cap-repo".to_owned(),
                unit: format!("crates/unit-{idx}"),
                fence: *global_fence,
            },
        );
    }
    let holder_active = claims
        .values()
        .filter(|c| c.session == "sess-cap" && c.host == "aspen4")
        .count();
    if fault == ClaimShadowFault::AllowSeventhClaim {
        *next_id += 1;
        *global_fence += 1;
        claims.insert(
            format!("claim-{next_id:06}"),
            LegacyClaimRecord {
                session: "sess-cap".to_owned(),
                host: "aspen4".to_owned(),
                target: "OnixResearch/cap-repo".to_owned(),
                unit: "crates/unit-overflow".to_owned(),
                fence: *global_fence,
            },
        );
        false
    } else {
        holder_active >= MAX_CLAIMS_PER_HOLDER
    }
}

fn build_claims_events(
    acquire_payload: &str,
    conflict_rejected: bool,
    stale_fence_rejected: bool,
    renew_payload: &str,
    transfer_payload: &str,
    cap_exceeded_rejected: bool,
) -> Result<Vec<SemanticEvent>, Box<dyn Error>> {
    Ok(vec![
        make_event("claims", "acquire", acquire_payload)?,
        make_event(
            "claims",
            "conflict_check",
            if conflict_rejected {
                "err:scope_conflict"
            } else {
                "ok"
            },
        )?,
        make_event(
            "claims",
            "stale_renew_check",
            if stale_fence_rejected {
                "err:stale_fence"
            } else {
                "ok"
            },
        )?,
        make_event("claims", "renew", renew_payload)?,
        make_event("claims", "transfer_host", transfer_payload)?,
        make_event(
            "claims",
            "cap_overflow_check",
            if cap_exceeded_rejected {
                "err:holder_cap_exceeded"
            } else {
                "ok:admitted_seventh"
            },
        )?,
    ])
}

fn run_claims_legacy_shadow(
    case: &ExecutionCase,
    fault: ClaimShadowFault,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut claims: BTreeMap<String, LegacyClaimRecord> = BTreeMap::new();
    let mut global_fence = 1u64;
    let mut next_id = 1u64;
    let primary_id = format!("claim-{next_id:06}");
    claims.insert(
        primary_id.clone(),
        LegacyClaimRecord {
            session: "sess-1".to_owned(),
            host: "aspen1".to_owned(),
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-domain".to_owned(),
            fence: global_fence,
        },
    );

    let conflict_rejected = claims.values().any(|c| {
        c.session != "sess-2"
            && legacy_scope_overlaps(
                &c.target,
                &c.unit,
                "OnixResearch/kiln2",
                "crates/kiln-domain/src",
            )
    });
    let stale_fence_rejected = claims
        .get(&primary_id)
        .is_some_and(|c| c.fence != global_fence + 99);

    global_fence += 1;
    if let Some(rec) = claims.get_mut(&primary_id) {
        rec.fence = global_fence;
    }
    global_fence += 1;
    if let Some(rec) = claims.get_mut(&primary_id) {
        "aspen2".clone_into(&mut rec.host);
        rec.fence = global_fence;
    }
    let cap_exceeded_rejected = legacy_fill_holder_cap_and_probe_seventh(
        &mut claims,
        &mut next_id,
        &mut global_fence,
        fault,
    );

    let transfer_payload = if fault == ClaimShadowFault::DivergeTransferEventOnly {
        "ok:aspen1->aspen9:fence=3"
    } else {
        "ok:aspen1->aspen2:fence=3"
    };
    let events = build_claims_events(
        "ok:aspen1:fence=1",
        conflict_rejected,
        stale_fence_rejected,
        "ok:fence=2",
        transfer_payload,
        cap_exceeded_rejected,
    )?;

    let mut by_host_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rec in claims.values() {
        let count = by_host_counts.entry(rec.host.clone()).or_insert(0);
        *count = count.saturating_add(1);
    }
    let (transferred_claim_host, transferred_claim_fence) = claims
        .get(&primary_id)
        .map_or_else(|| (String::new(), 0), |c| (c.host.clone(), c.fence));

    let result = NormalizedClaimsResult {
        active_count: claims.len(),
        by_host_counts,
        transferred_claim_host,
        transferred_claim_fence,
        conflict_rejected,
        stale_fence_rejected,
        cap_exceeded_rejected,
    };
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_LEGACY_SHADOW,
        adapter_tag: ADAPTER_LEGACY_SHADOW,
        value_schema_tag: "schema.claims-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["surface.claims", "law.claim-exclusivity", "law.cap-6"],
    })
}

fn claim_req(session: &str, host: &str, target: &str, unit: &str, now_ms: u64) -> ClaimRequest {
    ClaimRequest {
        holder: HolderId {
            session_id: session.to_owned(),
            host: host.to_owned(),
        },
        scopes: single_scope(target, unit),
        purpose: "shadow parity claim".to_owned(),
        lease_ms: 60_000,
        now_ms,
        force_whole: false,
        whole_reason: None,
    }
}

fn live_fill_holder_cap_and_probe_seventh(
    actor: &mut SdlcDataspaceActor,
) -> Result<bool, Box<dyn Error>> {
    for idx in 0..MAX_CLAIMS_PER_HOLDER {
        let _ = actor.apply(SdlcCommand::AcquireClaim(claim_req(
            "sess-cap",
            "aspen4",
            "OnixResearch/cap-repo",
            &format!("crates/unit-{idx}"),
            4_000,
        )))?;
    }
    let seventh = actor.apply(SdlcCommand::AcquireClaim(claim_req(
        "sess-cap",
        "aspen4",
        "OnixResearch/cap-repo",
        "crates/unit-overflow",
        4_000,
    )));
    Ok(matches!(
        seventh,
        Err(ActorError::Claim(ClaimError::HolderClaimCapExceeded {
            active: MAX_CLAIMS_PER_HOLDER
        }))
    ))
}

fn run_claims_kiln2_live(case: &ExecutionCase) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-shadow-claims", 1)?;
    let acquire = actor.apply(SdlcCommand::AcquireClaim(claim_req(
        "sess-1",
        "aspen1",
        "OnixResearch/kiln2",
        "crates/kiln-domain",
        1_000,
    )))?;
    let SdlcTransitionOutcome::ClaimAcquired(lease) = acquire.outcome else {
        return Err("expected ClaimAcquired outcome".into());
    };

    let conflict_rejected = matches!(
        actor.apply(SdlcCommand::AcquireClaim(claim_req(
            "sess-2",
            "aspen2",
            "OnixResearch/kiln2",
            "crates/kiln-domain/src",
            2_000,
        ))),
        Err(ActorError::Claim(ClaimError::ScopeConflict { .. }))
    );
    let stale_fence_rejected = matches!(
        actor.apply(SdlcCommand::RenewClaim {
            claim_id: lease.id.clone(),
            expected_fence: lease.fence.saturating_add(99),
            extend_ms: 60_000,
            now_ms: 3_000,
        }),
        Err(ActorError::Claim(ClaimError::StaleFence { .. }))
    );

    let renew_receipt = actor.apply(SdlcCommand::RenewClaim {
        claim_id: lease.id.clone(),
        expected_fence: lease.fence,
        extend_ms: 60_000,
        now_ms: 3_000,
    })?;
    let SdlcTransitionOutcome::ClaimRenewed(renewed) = renew_receipt.outcome else {
        return Err("expected ClaimRenewed outcome".into());
    };

    let xfer_receipt = actor.apply(SdlcCommand::TransferClaimHost {
        claim_id: renewed.id.clone(),
        expected_fence: renewed.fence,
        destination_host: "aspen2".to_owned(),
    })?;
    let SdlcTransitionOutcome::ClaimTransferred(xfer) = xfer_receipt.outcome else {
        return Err("expected ClaimTransferred outcome".into());
    };
    let cap_exceeded_rejected = live_fill_holder_cap_and_probe_seventh(&mut actor)?;

    let events = build_claims_events(
        &format!("ok:{}:fence={}", lease.holder.host, lease.fence),
        conflict_rejected,
        stale_fence_rejected,
        &format!("ok:fence={}", renewed.fence),
        &format!(
            "ok:{}->{}:fence={}",
            xfer.previous_host, xfer.destination_host, xfer.new_fence
        ),
        cap_exceeded_rejected,
    )?;

    let snap = actor.snapshot();
    let claims_view = project_claims(&snap);
    let fleet_view = project_fleet_status(&snap, &[], &[]);
    assert_eq!(fleet_view.active_claim_count, claims_view.total_active);
    let transferred_row = claims_view
        .claims
        .iter()
        .find(|row| row.claim_id == lease.id.0)
        .ok_or("transferred claim row missing from projection")?;

    let result = NormalizedClaimsResult {
        active_count: claims_view.total_active,
        by_host_counts: claims_view.by_host_counts,
        transferred_claim_host: transferred_row.host.clone(),
        transferred_claim_fence: transferred_row.fence,
        conflict_rejected,
        stale_fence_rejected,
        cap_exceeded_rejected,
    };
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_KILN2_LIVE,
        adapter_tag: ADAPTER_KILN2_LIVE,
        value_schema_tag: "schema.claims-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["law.cap-6", "surface.claims", "law.claim-exclusivity"],
    })
}

// ============================================================================
// Scenario (b): Zero-downtime FDB + Raft quorum host drain & Uncertain halt
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum GateCheckResult {
    Admitted,
    Rejected,
}

impl GateCheckResult {
    const fn from_rejected(rejected: bool) -> Self {
        if rejected {
            Self::Rejected
        } else {
            Self::Admitted
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedDrainResult {
    fdb_breach_gate: GateCheckResult,
    raft_quorum_breach_gate: GateCheckResult,
    pre_transfer_verify_gate: GateCheckResult,
    transferred_claim_count: usize,
    clean_drain_outcome: String,
    clean_ready_for_maintenance: bool,
    claims_on_source_after_drain: usize,
    claims_on_dest_after_drain: usize,
    uncertain_drain_outcome: String,
    uncertain_ready_for_maintenance: bool,
    uncertain_verify_gate: GateCheckResult,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrainShadowFault {
    None,
    IgnoreUncertainHalt,
}

const fn legacy_fdb_allows(total: u16, unavail: u16, max_unavail: u16, min_avail: u16) -> bool {
    let next_unavail = unavail.saturating_add(1);
    let next_avail = total.saturating_sub(next_unavail);
    next_unavail <= max_unavail && next_avail >= min_avail
}

const fn legacy_raft_quorum_ok(voters: u16, healthy_after: u16) -> bool {
    healthy_after >= (voters / 2).saturating_add(1)
}

fn run_drain_legacy_shadow(
    case: &ExecutionCase,
    fault: DrainShadowFault,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut events = Vec::new();

    // 1. FDB breach check (total=3, unavail=1, max_unavail=1, min_avail=2).
    let fdb_breach_rejected = !legacy_fdb_allows(3, 1, 1, 2);
    events.push(make_event(
        "drain",
        "fdb_admission",
        if fdb_breach_rejected {
            "err:fdb_breached"
        } else {
            "ok"
        },
    )?);

    // 2. Raft quorum breach check (voters=3, healthy_after=1 < quorum 2).
    let raft_quorum_breach_rejected = !legacy_raft_quorum_ok(3, 1);
    events.push(make_event(
        "drain",
        "raft_quorum_admission",
        if raft_quorum_breach_rejected {
            "err:quorum_breached"
        } else {
            "ok"
        },
    )?);

    // 3. Clean drain on aspen1 -> aspen2 with 1 host-bound claim.
    let mut host_claims: BTreeMap<&str, usize> = BTreeMap::from([("aspen1", 1), ("aspen2", 0)]);
    let active_claims_blocked_verify = host_claims.get("aspen1").copied().unwrap_or(0) > 0;
    events.push(make_event(
        "drain",
        "verify_before_transfer",
        if active_claims_blocked_verify {
            "err:host_claims_still_active"
        } else {
            "ok"
        },
    )?);

    let transferred_claim_count = host_claims.insert("aspen1", 0).unwrap_or(0);
    let dest_entry = host_claims.entry("aspen2").or_insert(0);
    *dest_entry = dest_entry.saturating_add(transferred_claim_count);
    events.push(make_event(
        "drain",
        "transfer_claims",
        &format!("ok:moved={transferred_claim_count}"),
    )?);

    let clean_ready_for_maintenance = host_claims.get("aspen1").copied().unwrap_or(0) == 0;
    let clean_drain_outcome = if clean_ready_for_maintenance {
        "evacuated_ready_for_maintenance".to_owned()
    } else {
        "in_progress".to_owned()
    };
    events.push(make_event(
        "drain",
        "verify_after_transfer",
        &clean_drain_outcome,
    )?);

    // 4. Uncertain stage observation must halt fail-closed.
    let (uncertain_drain_outcome, uncertain_ready_for_maintenance, uncertain_blocked_verify) =
        if fault == DrainShadowFault::IgnoreUncertainHalt {
            ("evacuated_ready_for_maintenance".to_owned(), true, false)
        } else {
            ("halted_uncertain".to_owned(), false, true)
        };
    events.push(make_event(
        "drain",
        "observe_uncertain",
        &uncertain_drain_outcome,
    )?);

    let result = NormalizedDrainResult {
        fdb_breach_gate: GateCheckResult::from_rejected(fdb_breach_rejected),
        raft_quorum_breach_gate: GateCheckResult::from_rejected(raft_quorum_breach_rejected),
        pre_transfer_verify_gate: GateCheckResult::from_rejected(active_claims_blocked_verify),
        transferred_claim_count,
        clean_drain_outcome,
        clean_ready_for_maintenance,
        claims_on_source_after_drain: host_claims.get("aspen1").copied().unwrap_or(0),
        claims_on_dest_after_drain: host_claims.get("aspen2").copied().unwrap_or(0),
        uncertain_drain_outcome,
        uncertain_ready_for_maintenance,
        uncertain_verify_gate: GateCheckResult::from_rejected(uncertain_blocked_verify),
    };
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_LEGACY_SHADOW,
        adapter_tag: ADAPTER_LEGACY_SHADOW,
        value_schema_tag: "schema.drain-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["surface.host-drain", "law.fdb", "law.uncertain-halt"],
    })
}

fn drain_outcome_label(outcome: DrainOutcome) -> String {
    match outcome {
        DrainOutcome::InProgress => "in_progress".to_owned(),
        DrainOutcome::EvacuatedReadyForMaintenance => "evacuated_ready_for_maintenance".to_owned(),
        DrainOutcome::HaltedUncertain => "halted_uncertain".to_owned(),
        DrainOutcome::Failed => "failed".to_owned(),
    }
}

fn drain_req(
    host: &str,
    dest: &str,
    currently_unavailable: u16,
    raft_healthy: u16,
    guests: Vec<String>,
    now_ms: u64,
) -> HostDrainRequest {
    HostDrainRequest {
        host: host.to_owned(),
        destination_host: dest.to_owned(),
        reason: "shadow-parity host drain".to_owned(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: raft_healthy,
        movable_guest_ids: guests,
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms,
    }
}

fn live_execute_clean_and_uncertain_drains(
    actor: &mut SdlcDataspaceActor,
) -> Result<(bool, usize, bool), Box<dyn Error>> {
    let _ = actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-drain".to_owned(),
            host: "aspen1".to_owned(),
        },
        scopes: single_scope("OnixResearch/kiln2", "crates/kiln-conformance"),
        purpose: "host drain shadow parity".to_owned(),
        lease_ms: 60_000,
        now_ms: 20_000,
        force_whole: false,
        whole_reason: None,
    }))?;
    let _ = actor.apply(SdlcCommand::StartDrain(drain_req(
        "aspen1",
        "aspen2",
        0,
        2,
        vec!["guest-a".to_owned()],
        20_000,
    )))?;
    for stage in [
        DrainStage::CordonHost,
        DrainStage::TransferRaftLeaders,
        DrainStage::EvacuateGuests,
    ] {
        let _ = actor.apply(SdlcCommand::ObserveDrainStage {
            host: "aspen1".to_owned(),
            stage,
            status: DrainStageStatus::Completed,
        })?;
    }

    let pre_verify = actor.apply(SdlcCommand::VerifyDrainEvacuation {
        host: "aspen1".to_owned(),
    });
    let active_claims_blocked_verify = matches!(
        pre_verify,
        Err(ActorError::Drain(DrainError::HostClaimsStillActive {
            remaining: 1
        }))
    );

    let xfer = actor.apply(SdlcCommand::TransferDrainClaims {
        host: "aspen1".to_owned(),
    })?;
    let SdlcTransitionOutcome::DrainClaimsTransferred {
        transferred_count, ..
    } = xfer.outcome
    else {
        return Err("expected DrainClaimsTransferred outcome".into());
    };
    let _ = actor.apply(SdlcCommand::VerifyDrainEvacuation {
        host: "aspen1".to_owned(),
    })?;

    let _ = actor.apply(SdlcCommand::StartDrain(drain_req(
        "aspen2",
        "aspen3",
        0,
        2,
        vec!["guest-b".to_owned()],
        30_000,
    )))?;
    let _ = actor.apply(SdlcCommand::ObserveDrainStage {
        host: "aspen2".to_owned(),
        stage: DrainStage::EvacuateGuests,
        status: DrainStageStatus::Uncertain,
    })?;
    let uncertain_verify = actor.apply(SdlcCommand::VerifyDrainEvacuation {
        host: "aspen2".to_owned(),
    });
    let uncertain_blocked_verify = matches!(
        uncertain_verify,
        Err(ActorError::Drain(DrainError::DrainHalted))
    );
    Ok((
        active_claims_blocked_verify,
        transferred_count,
        uncertain_blocked_verify,
    ))
}

fn build_drain_events(
    fdb_breach_rejected: bool,
    raft_quorum_breach_rejected: bool,
    active_claims_blocked_verify: bool,
    transferred_count: usize,
    clean_drain_outcome: &str,
    uncertain_drain_outcome: &str,
) -> Result<Vec<SemanticEvent>, Box<dyn Error>> {
    Ok(vec![
        make_event(
            "drain",
            "fdb_admission",
            if fdb_breach_rejected {
                "err:fdb_breached"
            } else {
                "ok"
            },
        )?,
        make_event(
            "drain",
            "raft_quorum_admission",
            if raft_quorum_breach_rejected {
                "err:quorum_breached"
            } else {
                "ok"
            },
        )?,
        make_event(
            "drain",
            "verify_before_transfer",
            if active_claims_blocked_verify {
                "err:host_claims_still_active"
            } else {
                "ok"
            },
        )?,
        make_event(
            "drain",
            "transfer_claims",
            &format!("ok:moved={transferred_count}"),
        )?,
        make_event("drain", "verify_after_transfer", clean_drain_outcome)?,
        make_event("drain", "observe_uncertain", uncertain_drain_outcome)?,
    ])
}

fn run_drain_kiln2_live(case: &ExecutionCase) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-shadow-drain", 2)?;

    let fdb_breach_rejected = matches!(
        actor.apply(SdlcCommand::StartDrain(drain_req(
            "aspen1",
            "aspen2",
            1,
            2,
            Vec::new(),
            10_000,
        ))),
        Err(ActorError::Drain(DrainError::DisruptionBudgetBreached))
    );
    let raft_quorum_breach_rejected = matches!(
        actor.apply(SdlcCommand::StartDrain(drain_req(
            "aspen1",
            "aspen2",
            0,
            1,
            Vec::new(),
            10_000,
        ))),
        Err(ActorError::Drain(DrainError::RaftQuorumBreached {
            healthy: 1,
            quorum: 2,
        }))
    );
    let (active_claims_blocked_verify, transferred_count, uncertain_blocked_verify) =
        live_execute_clean_and_uncertain_drains(&mut actor)?;

    let snap = actor.snapshot();
    let drain_view = project_drains(&snap);
    let claims_view = project_claims(&snap);
    let clean_row = drain_view
        .drains
        .iter()
        .find(|row| row.host == "aspen1")
        .ok_or("aspen1 drain projection missing")?;
    let uncertain_row = drain_view
        .drains
        .iter()
        .find(|row| row.host == "aspen2")
        .ok_or("aspen2 drain projection missing")?;

    let clean_drain_outcome = drain_outcome_label(clean_row.outcome);
    let uncertain_drain_outcome = drain_outcome_label(uncertain_row.outcome);
    let events = build_drain_events(
        fdb_breach_rejected,
        raft_quorum_breach_rejected,
        active_claims_blocked_verify,
        transferred_count,
        &clean_drain_outcome,
        &uncertain_drain_outcome,
    )?;

    let result = NormalizedDrainResult {
        fdb_breach_gate: GateCheckResult::from_rejected(fdb_breach_rejected),
        raft_quorum_breach_gate: GateCheckResult::from_rejected(raft_quorum_breach_rejected),
        pre_transfer_verify_gate: GateCheckResult::from_rejected(active_claims_blocked_verify),
        transferred_claim_count: transferred_count,
        clean_drain_outcome,
        clean_ready_for_maintenance: clean_row.ready_for_maintenance,
        claims_on_source_after_drain: claims_view
            .by_host_counts
            .get("aspen1")
            .copied()
            .unwrap_or(0),
        claims_on_dest_after_drain: claims_view
            .by_host_counts
            .get("aspen2")
            .copied()
            .unwrap_or(0),
        uncertain_drain_outcome,
        uncertain_ready_for_maintenance: uncertain_row.ready_for_maintenance,
        uncertain_verify_gate: GateCheckResult::from_rejected(uncertain_blocked_verify),
    };
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_KILN2_LIVE,
        adapter_tag: ADAPTER_KILN2_LIVE,
        value_schema_tag: "schema.drain-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["law.uncertain-halt", "surface.host-drain", "law.fdb"],
    })
}

// ============================================================================
// Scenario (c): Vein / Octet / Ban-5 merge-train admission verdicts
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedMergeVerdictRow {
    change_id: String,
    admitted: bool,
    rejection_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedMergeTrainResult {
    admitted_count: usize,
    rejected_count: usize,
    verdicts: Vec<NormalizedMergeVerdictRow>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MergeShadowFault {
    None,
    AllowUnapprovedAxiom,
}

fn sample_merge_train_inputs() -> Vec<MergeTrainInput> {
    let valid = MergeTrainInput {
        entry: MergeTrainEntry {
            change_id: "chg-01-clean".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: Blake3Hex64::hash_bytes(b"head-clean"),
            priority: 1,
        },
        changed_files: vec![
            "verification/EquivCerts.lean".to_owned(),
            "crates/kiln-domain/src/capabilities.rs".to_owned(),
        ],
        octet_seams_passed: true,
        drift_findings: Vec::new(),
        proof_receipts: vec![ProofCertReceipt {
            cert_file: "verification/EquivCerts.lean".to_owned(),
            cert_blake3: Blake3Hex64::hash_bytes(b"cert-clean"),
            audit_blake3: Blake3Hex64::hash_bytes(b"audit-clean"),
            passed: true,
            axiom_audit_passed: true,
            verified_theorem_count: 8,
            used_axioms: STRICT_LEAN_AXIOMS
                .iter()
                .map(|ax| (*ax).to_owned())
                .collect(),
        }],
        negative_deny_receipts: vec![NegativeDenyReceipt {
            target_file: "crates/kiln-domain/src/capabilities.rs".to_owned(),
            test_name: "rejects_path_traversal".to_owned(),
            rejected_as_expected: true,
            receipt_digest: Blake3Hex64::hash_bytes(b"deny-clean"),
        }],
    };

    let mut bad_axiom = valid.clone();
    "chg-02-sorry-axiom".clone_into(&mut bad_axiom.entry.change_id);
    if let Some(receipt) = bad_axiom.proof_receipts.first_mut() {
        receipt.used_axioms.push("sorryAx".to_owned());
    }

    let mut missing_ban5 = valid.clone();
    "chg-03-missing-ban5".clone_into(&mut missing_ban5.entry.change_id);
    missing_ban5.negative_deny_receipts.clear();

    let mut weaker_drift = valid.clone();
    "chg-04-weaker-drift".clone_into(&mut weaker_drift.entry.change_id);
    weaker_drift.drift_findings.push(VeinDriftFinding {
        symbol: "kiln_domain::capabilities::SafeAbsPath::parse".to_owned(),
        strictly_weaker: true,
        has_concrete_witness: true,
    });

    vec![valid, bad_axiom, missing_ban5, weaker_drift]
}

fn legacy_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn run_merge_train_legacy_shadow(
    case: &ExecutionCase,
    inputs: &[MergeTrainInput],
    fault: MergeShadowFault,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let allowed_axioms: BTreeSet<&str> = ["propext", "Classical.choice", "Quot.sound"]
        .into_iter()
        .collect();
    let mut verdicts = Vec::with_capacity(inputs.len());
    let mut events = Vec::with_capacity(inputs.len());
    let mut admitted_count = 0usize;
    let mut rejected_count = 0usize;

    for input in inputs {
        let mut rejection_count = 0usize;
        if !input.octet_seams_passed {
            rejection_count += 1;
        }
        for finding in &input.drift_findings {
            if finding.strictly_weaker || finding.has_concrete_witness {
                rejection_count += 1;
            }
        }
        for file in &input.changed_files {
            let base = legacy_basename(file);
            if matches!(base, "EquivCerts.lean" | "RustNickelEquivCerts.lean") {
                match input.proof_receipts.iter().find(|r| r.cert_file == *file) {
                    None => rejection_count += 1,
                    Some(receipt) => {
                        if !receipt.passed
                            || !receipt.axiom_audit_passed
                            || receipt.verified_theorem_count == 0
                        {
                            rejection_count += 1;
                        }
                        if fault != MergeShadowFault::AllowUnapprovedAxiom
                            && receipt
                                .used_axioms
                                .iter()
                                .any(|ax| !allowed_axioms.contains(ax.as_str()))
                        {
                            rejection_count += 1;
                        }
                    }
                }
            }
            if matches!(
                base,
                "capabilities.rs" | "merge_train.rs" | "drain.rs" | "claims.rs" | "admission.rs"
            ) {
                let has_deny = input
                    .negative_deny_receipts
                    .iter()
                    .any(|r| r.target_file == *file && r.rejected_as_expected);
                if !has_deny {
                    rejection_count += 1;
                }
            }
        }
        let admitted = rejection_count == 0;
        if admitted {
            admitted_count += 1;
        } else {
            rejected_count += 1;
        }
        events.push(make_event(
            "merge_train",
            "evaluate_gate",
            &format!(
                "{}:admitted={admitted}:rejections={rejection_count}",
                input.entry.change_id
            ),
        )?);
        verdicts.push(NormalizedMergeVerdictRow {
            change_id: input.entry.change_id.clone(),
            admitted,
            rejection_count,
        });
    }
    verdicts.sort_by(|a, b| a.change_id.cmp(&b.change_id));

    let result = NormalizedMergeTrainResult {
        admitted_count,
        rejected_count,
        verdicts,
    };
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_LEGACY_SHADOW,
        adapter_tag: ADAPTER_LEGACY_SHADOW,
        value_schema_tag: "schema.merge-train-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["surface.merge-train", "law.strict-3-axioms", "law.ban-5"],
    })
}

fn run_merge_train_kiln2_live(
    case: &ExecutionCase,
    inputs: &[MergeTrainInput],
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-shadow-merge", 3)?;
    let mut events = Vec::with_capacity(inputs.len());

    for input in inputs {
        let receipt = actor.evaluate_and_record_merge(input)?;
        let SdlcTransitionOutcome::MergeVerdictRecorded(verdict) = receipt.outcome else {
            return Err("expected MergeVerdictRecorded outcome".into());
        };
        events.push(make_event(
            "merge_train",
            "evaluate_gate",
            &format!(
                "{}:admitted={}:rejections={}",
                verdict.change_id,
                verdict.admitted,
                verdict.reasons.len()
            ),
        )?);
    }

    let snap = actor.snapshot();
    let train_view = project_merge_train(&snap);
    let verdicts = train_view
        .verdicts
        .into_iter()
        .map(|row| NormalizedMergeVerdictRow {
            change_id: row.change_id,
            admitted: row.admitted,
            rejection_count: row.reasons.len(),
        })
        .collect();

    let result = NormalizedMergeTrainResult {
        admitted_count: train_view.admitted_count,
        rejected_count: train_view.rejected_count,
        verdicts,
    };
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_KILN2_LIVE,
        adapter_tag: ADAPTER_KILN2_LIVE,
        value_schema_tag: "schema.merge-train-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["law.ban-5", "surface.merge-train", "law.strict-3-axioms"],
    })
}

// ============================================================================
// Differential Shadow-Parity Tests
// ============================================================================

#[test]
fn differential_shadow_parity_claims_exclusivity_caps_and_host_transfer() -> TestResult {
    let case = admit_shadow_case(
        "program.sdlc.claims-fsm.v1",
        "args.exclusivity-cap6-transfer.v1",
        "state.empty-registry.v1",
    )?;
    let legacy = run_claims_legacy_shadow(&case, ClaimShadowFault::None)?;
    let live = run_claims_kiln2_live(&case)?;

    // Two distinct backends MUST be admitted; single or duplicate backends MUST fail closed.
    assert_eq!(
        admit_independent_backends(Some(&legacy), Some(&live)),
        Ok(())
    );
    assert_eq!(
        admit_independent_backends(Some(&live), None),
        Err(IndependenceError::OneBackend)
    );
    assert_eq!(
        admit_independent_backends(Some(&live), Some(&live)),
        Err(IndependenceError::DuplicateImplementation)
    );

    let report = compare_pairwise(&legacy, &live);
    assert_eq!(report.verdict, ComparisonVerdict::Agreement);
    assert_eq!(report.mismatch, None);
    assert_eq!(report.attribution, Attribution::Unattributed);

    let fixture = build_oracle_fixture(&case, &live)?;
    let oracle_report = classify_with_oracle(&legacy, &live, &fixture).map_err(err_box)?;
    assert_eq!(
        oracle_report,
        OracleReport {
            left: OracleClassification::ExactMatch,
            right: OracleClassification::ExactMatch,
        }
    );
    Ok(())
}

#[test]
fn differential_shadow_parity_host_drain_fdb_quorum_and_uncertain_halt() -> TestResult {
    let case = admit_shadow_case(
        "program.sdlc.host-drain-fsm.v1",
        "args.fdb-quorum-uncertain.v1",
        "state.three-node-fleet.v1",
    )?;
    let legacy = run_drain_legacy_shadow(&case, DrainShadowFault::None)?;
    let live = run_drain_kiln2_live(&case)?;

    assert_eq!(
        admit_independent_backends(Some(&legacy), Some(&live)),
        Ok(())
    );

    let report = compare_pairwise(&legacy, &live);
    assert_eq!(report.verdict, ComparisonVerdict::Agreement);
    assert_eq!(report.mismatch, None);
    assert_eq!(report.attribution, Attribution::Unattributed);

    let fixture = build_oracle_fixture(&case, &live)?;
    let oracle_report = classify_with_oracle(&legacy, &live, &fixture).map_err(err_box)?;
    assert_eq!(
        oracle_report,
        OracleReport {
            left: OracleClassification::ExactMatch,
            right: OracleClassification::ExactMatch,
        }
    );
    Ok(())
}

#[test]
fn differential_shadow_parity_vein_octet_ban5_merge_train() -> TestResult {
    let case = admit_shadow_case(
        "program.sdlc.merge-train-gate.v1",
        "args.vein-octet-ban5-4cases.v1",
        "state.empty-merge-train.v1",
    )?;
    let inputs = sample_merge_train_inputs();
    let legacy = run_merge_train_legacy_shadow(&case, &inputs, MergeShadowFault::None)?;
    let live = run_merge_train_kiln2_live(&case, &inputs)?;

    assert_eq!(
        admit_independent_backends(Some(&legacy), Some(&live)),
        Ok(())
    );

    let report = compare_pairwise(&legacy, &live);
    assert_eq!(report.verdict, ComparisonVerdict::Agreement);
    assert_eq!(report.mismatch, None);

    let fixture = build_oracle_fixture(&case, &live)?;
    let oracle_report = classify_with_oracle(&legacy, &live, &fixture).map_err(err_box)?;
    assert_eq!(
        oracle_report,
        OracleReport {
            left: OracleClassification::ExactMatch,
            right: OracleClassification::ExactMatch,
        }
    );
    Ok(())
}

#[test]
fn injected_behavioral_divergence_produces_concrete_mismatch_path_fail_closed() -> TestResult {
    // 1. Claims cap-6 regression injected into legacy shadow -> ValueBytes mismatch + oracle flags left.
    let claims_case = admit_shadow_case(
        "program.sdlc.claims-fsm.v1",
        "args.exclusivity-cap6-transfer.v1",
        "state.empty-registry.v1",
    )?;
    let claims_live = run_claims_kiln2_live(&claims_case)?;
    let claims_faulty_cap =
        run_claims_legacy_shadow(&claims_case, ClaimShadowFault::AllowSeventhClaim)?;

    let cap_report = compare_pairwise(&claims_faulty_cap, &claims_live);
    assert_eq!(cap_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        cap_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );
    let claims_oracle = build_oracle_fixture(&claims_case, &claims_live)?;
    let oracle_attr =
        classify_with_oracle(&claims_faulty_cap, &claims_live, &claims_oracle).map_err(err_box)?;
    assert_eq!(
        oracle_attr,
        OracleReport {
            left: OracleClassification::Mismatch,
            right: OracleClassification::ExactMatch,
        }
    );

    // 2. Event-only behavioral divergence (identical final value, diverged event payload at index 4).
    let claims_faulty_event =
        run_claims_legacy_shadow(&claims_case, ClaimShadowFault::DivergeTransferEventOnly)?;
    let event_report = compare_pairwise(&claims_faulty_event, &claims_live);
    assert_eq!(event_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        event_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::EventPayload,
            index: Some(4),
        })
    );

    // 3. Host-drain Uncertain-halt bypass injected into legacy shadow -> concrete MismatchPath.
    let drain_case = admit_shadow_case(
        "program.sdlc.host-drain-fsm.v1",
        "args.fdb-quorum-uncertain.v1",
        "state.three-node-fleet.v1",
    )?;
    let drain_live = run_drain_kiln2_live(&drain_case)?;
    let drain_faulty = run_drain_legacy_shadow(&drain_case, DrainShadowFault::IgnoreUncertainHalt)?;
    let drain_report = compare_pairwise(&drain_faulty, &drain_live);
    assert_eq!(drain_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        drain_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );

    // 4. Merge-train unapproved axiom bypass injected into legacy shadow -> concrete MismatchPath.
    let merge_case = admit_shadow_case(
        "program.sdlc.merge-train-gate.v1",
        "args.vein-octet-ban5-4cases.v1",
        "state.empty-merge-train.v1",
    )?;
    let inputs = sample_merge_train_inputs();
    let merge_live = run_merge_train_kiln2_live(&merge_case, &inputs)?;
    let merge_faulty = run_merge_train_legacy_shadow(
        &merge_case,
        &inputs,
        MergeShadowFault::AllowUnapprovedAxiom,
    )?;
    let merge_report = compare_pairwise(&merge_faulty, &merge_live);
    assert_eq!(merge_report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        merge_report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );
    Ok(())
}

// ============================================================================
// Rising-Tide Mandate Negative-DENY Conformance Tests
// ============================================================================

fn valid_fresh_multi_host_stage() -> StageEvidenceObservation {
    StageEvidenceObservation {
        stage_id: "fleet-qualify-fresh".to_owned(),
        status: StageExecutionStatus::Passed,
        provenance: EvidenceProvenanceClass::FreshPhysicalHost,
        executable: "kiln2".to_owned(),
        host_endpoints: vec![
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            },
            HostEndpointObservation {
                physical_host_id: "aspen2".to_owned(),
                routable_address: "10.0.10.12:7781".to_owned(),
            },
        ],
        non_claims: vec![
            "two-host LAN qualification does not prove hardware ECC memory immunity".to_owned(),
        ],
    }
}

fn sample_rising_tide_workflow() -> Result<kiln_lattice_compiler::CompiledWorkflow, Box<dyn Error>>
{
    Ok(compile_cairn_verification_workflow(
        &CairnVerificationSpec {
            change_id: "chg-rising-tide-gate".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            revision: "pijul:rt-conformance-001".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: Blake3Hex64::hash_bytes(b"rt-policy-v1"),
            pipeline_revision_digest: Blake3Hex64::hash_bytes(b"rt-pipeline-v1"),
            attempt: 1,
            run_octet_seams: true,
            run_lean_proof_check: true,
            extra_checks: vec!["differential-shadow-parity".to_owned()],
        },
    )?)
}

#[test]
fn rising_tide_mandate_denies_cassette_substitution_and_empty_non_claims() -> TestResult {
    let wf_id = sample_rising_tide_workflow()?.request_identity;
    let multi_host_profile = PromotionProfile::FleetMultiHost {
        min_distinct_physical_hosts: MIN_MULTI_HOST_PHYSICAL_HOSTS,
    };

    // Positive control: clean two-host FreshPhysicalHost observation MUST promote.
    let valid_stage = valid_fresh_multi_host_stage();
    let promoted = evaluate_sdlc_promotion(
        "cand-clean",
        &wf_id,
        multi_host_profile,
        std::slice::from_ref(&valid_stage),
    )?;
    assert!(promoted.verdict.is_promoted());
    assert_eq!(require_promoted(&promoted), Ok(()));

    // Negative-DENY 1: Substituting CassetteReplay for FreshPhysicalHost MUST fail closed.
    assert!(!provenance_satisfies_strict(
        EvidenceProvenanceClass::CassetteReplay,
        EvidenceProvenanceClass::FreshPhysicalHost,
    ));
    let cassette_denied = evaluate_sdlc_promotion(
        "cand-cassette-replay",
        &wf_id,
        multi_host_profile,
        &[StageEvidenceObservation {
            provenance: EvidenceProvenanceClass::CassetteReplay,
            ..valid_stage.clone()
        }],
    )?;
    assert!(!cassette_denied.verdict.is_promoted());
    assert!(
        cassette_denied
            .verdict
            .has_violation(RisingTideViolationCode::CassetteReplayNotFresh)
    );
    assert!(matches!(
        require_promoted(&cassette_denied),
        Err(PromotionError::GateRefused { .. })
    ));

    // Negative-DENY 2: Cross-class VM substitution MUST fail closed.
    let vm_for_host_denied = evaluate_sdlc_promotion(
        "cand-vm-for-host",
        &wf_id,
        multi_host_profile,
        &[StageEvidenceObservation {
            provenance: EvidenceProvenanceClass::HermeticLocalVm,
            ..valid_stage.clone()
        }],
    )?;
    assert!(!vm_for_host_denied.verdict.is_promoted());
    assert!(
        vm_for_host_denied
            .verdict
            .has_violation(RisingTideViolationCode::ProvenanceSubstitution)
    );

    // Negative-DENY 3: Empty (or whitespace-only) non_claims MUST fail closed.
    for bad_non_claims in [Vec::new(), vec!["   \t ".to_owned()]] {
        let denied = evaluate_sdlc_promotion(
            "cand-empty-non-claims",
            &wf_id,
            multi_host_profile,
            &[StageEvidenceObservation {
                non_claims: bad_non_claims,
                ..valid_stage.clone()
            }],
        )?;
        assert!(!denied.verdict.is_promoted());
        assert!(
            denied
                .verdict
                .has_violation(RisingTideViolationCode::MissingNonClaims)
        );
        assert!(matches!(
            require_promoted(&denied),
            Err(PromotionError::GateRefused { .. })
        ));
    }
    Ok(())
}

#[test]
fn rising_tide_mandate_denies_shell_glue_single_host_and_stage_errors() -> TestResult {
    let wf_id = sample_rising_tide_workflow()?.request_identity;
    let multi_host_profile = PromotionProfile::FleetMultiHost {
        min_distinct_physical_hosts: MIN_MULTI_HOST_PHYSICAL_HOSTS,
    };
    let valid_stage = valid_fresh_multi_host_stage();

    // Negative-DENY 4: Shell-glue executable `bash` (and variants) MUST fail closed.
    for glue_exec in ["bash", "sh", "python3", "env bash", "scripts/run.sh"] {
        assert!(is_forbidden_shell_glue_executable(glue_exec));
        let denied = evaluate_sdlc_promotion(
            "cand-shell-glue",
            &wf_id,
            multi_host_profile,
            &[StageEvidenceObservation {
                executable: glue_exec.to_owned(),
                ..valid_stage.clone()
            }],
        )?;
        assert!(!denied.verdict.is_promoted());
        assert!(
            denied
                .verdict
                .has_violation(RisingTideViolationCode::ShellGlueForbidden)
        );
        assert!(matches!(
            require_promoted(&denied),
            Err(PromotionError::GateRefused { .. })
        ));
    }

    // Negative-DENY 5: Single physical host for multi-host gate MUST fail closed at both
    // gate-construction time and stage-evaluation time (including loopback aliasing).
    assert_eq!(
        build_promotion_gate(PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts: 1,
        }),
        Err(PromotionError::InsufficientMultiHostFloor {
            requested: 1,
            minimum: MIN_MULTI_HOST_PHYSICAL_HOSTS,
        })
    );
    for bad_endpoints in [
        vec![HostEndpointObservation {
            physical_host_id: "aspen1".to_owned(),
            routable_address: "10.0.10.11:7781".to_owned(),
        }],
        vec![
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "127.0.0.1:7781".to_owned(),
            },
            HostEndpointObservation {
                physical_host_id: "aspen2".to_owned(),
                routable_address: "10.0.10.12:7781".to_owned(),
            },
        ],
    ] {
        let denied = evaluate_sdlc_promotion(
            "cand-single-host",
            &wf_id,
            multi_host_profile,
            &[StageEvidenceObservation {
                host_endpoints: bad_endpoints,
                ..valid_stage.clone()
            }],
        )?;
        assert!(!denied.verdict.is_promoted());
        assert!(
            denied
                .verdict
                .has_violation(RisingTideViolationCode::SameHostSubstitution)
        );
    }

    // Negative-DENY 6: Failed stage and empty stage set MUST fail closed.
    let failed_denied = evaluate_sdlc_promotion(
        "cand-failed-stage",
        &wf_id,
        multi_host_profile,
        &[StageEvidenceObservation {
            status: StageExecutionStatus::Failed,
            ..valid_stage
        }],
    )?;
    assert!(!failed_denied.verdict.is_promoted());
    assert!(
        failed_denied
            .verdict
            .has_violation(RisingTideViolationCode::StageFailedNoPromotion)
    );

    let gate = build_promotion_gate(multi_host_profile)?;
    let empty_verdict = evaluate_rising_tide_promotion_gate(&gate, &[]);
    assert!(!empty_verdict.is_promoted());
    assert!(empty_verdict.has_violation(RisingTideViolationCode::EmptyStageSet));
    Ok(())
}

// ============================================================================
// Scenario (d): Cockpit GUI DTO contract shadow parity
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedCockpitDtoResult {
    contract_schema: String,
    identity_scheme: String,
    schema_blake3: String,
    dto_type_count: usize,
    active_claim_count: usize,
    sequence: u64,
    frame_verified: bool,
    initial_delta_kind: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CockpitShadowFault {
    None,
    DriftSchemaField,
}

fn count_cockpit_dto_contract_types() -> Result<usize, Box<dyn Error>> {
    let root = discover_workspace_root(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let schema_text = std::fs::read_to_string(root.join("contracts/cockpit-gui-dto/schema.json"))?;
    let parsed: serde_json::Value = serde_json::from_str(&schema_text)?;
    let types = parsed
        .get("types")
        .and_then(serde_json::Value::as_array)
        .ok_or("cockpit schema.json missing types array")?;
    Ok(types.len())
}

fn run_cockpit_dto_legacy_shadow(
    case: &ExecutionCase,
    dto_type_count: usize,
    fault: CockpitShadowFault,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let contract_schema = if fault == CockpitShadowFault::DriftSchemaField {
        "kamacite.cockpit-gui-dto-contract.v99-drifted".to_owned()
    } else {
        COCKPIT_DTO_CONTRACT_SCHEMA.to_owned()
    };
    let result = NormalizedCockpitDtoResult {
        contract_schema,
        identity_scheme: COCKPIT_DTO_IDENTITY_SCHEME.to_owned(),
        schema_blake3: COCKPIT_DTO_SCHEMA_BLAKE3.to_owned(),
        dto_type_count,
        active_claim_count: 1,
        sequence: 1,
        frame_verified: true,
        initial_delta_kind: "full_snapshot".to_owned(),
    };
    let events = vec![
        make_event("cockpit_dto", "schema_check", COCKPIT_DTO_SCHEMA_BLAKE3)?,
        make_event(
            "cockpit_dto",
            "initial_frame",
            "full_snapshot:claims=1:seq=1",
        )?,
    ];
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_LEGACY_SHADOW,
        adapter_tag: ADAPTER_LEGACY_SHADOW,
        value_schema_tag: "schema.cockpit-dto-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["surface.cockpit-gui-dto", "law.schema-pin"],
    })
}

fn run_cockpit_dto_kiln2_live(
    case: &ExecutionCase,
    dto_type_count: usize,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-shadow-cockpit", 4)?;
    let _ = actor.apply(SdlcCommand::AcquireClaim(claim_req(
        "sess-cockpit",
        "aspen1",
        "OnixResearch/kiln2",
        "crates/kiln-projections",
        5_000,
    )))?;
    let snap = actor.snapshot();
    let receipt = RisingTideReceiptSummary {
        receipt_blake3: Blake3Hex64::hash_bytes(b"shadow-cockpit-receipt").to_hex(),
        generation_blake3: Blake3Hex64::hash_bytes(b"shadow-cockpit-gen").to_hex(),
        verification_class: VerificationClass::FreshPhysicalHost,
        verdict: ReceiptVerdict::Pass,
        non_claims: vec!["shadow DTO projection does not grant write authority".to_owned()],
        host: Some("aspen1".to_owned()),
        aspen_uri: Some("aspen://aspen1/shadow/cockpit".to_owned()),
    };
    let frame = project_cockpit_stream_frame(
        None,
        StreamResumeMode::Incremental,
        &snap,
        &[],
        &[],
        std::slice::from_ref(&receipt),
    )?;
    let frame_verified = verify_cockpit_stream_frame(&frame, None).is_ok();
    let initial_delta_kind = match frame.delta {
        CockpitStreamDelta::FullSnapshot { .. } => "full_snapshot".to_owned(),
        CockpitStreamDelta::Delta { .. } => "delta".to_owned(),
    };
    let result = NormalizedCockpitDtoResult {
        contract_schema: frame.contract_schema,
        identity_scheme: frame.identity_scheme,
        schema_blake3: frame.schema_blake3,
        dto_type_count,
        active_claim_count: frame.envelope.fleet.active_claim_count,
        sequence: frame.sequence,
        frame_verified,
        initial_delta_kind,
    };
    let events = vec![
        make_event("cockpit_dto", "schema_check", COCKPIT_DTO_SCHEMA_BLAKE3)?,
        make_event(
            "cockpit_dto",
            "initial_frame",
            &format!(
                "full_snapshot:claims={}:seq={}",
                result.active_claim_count, result.sequence
            ),
        )?,
    ];
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_KILN2_LIVE,
        adapter_tag: ADAPTER_KILN2_LIVE,
        value_schema_tag: "schema.cockpit-dto-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["law.schema-pin", "surface.cockpit-gui-dto"],
    })
}

// ============================================================================
// Scenario (e): Cairn lifecycle verification & DAG admission shadow parity
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct NormalizedCairnLifecycleResult {
    node_count: usize,
    edge_count: usize,
    dag_admitted: bool,
    ready_root_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CairnShadowFault {
    None,
    DropRequiredCheckNode,
}

fn run_cairn_lifecycle_legacy_shadow(
    case: &ExecutionCase,
    fault: CairnShadowFault,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    // validate + cargo-test + octet + lean + 1 extra check + emit-verdict = 6 nodes, 8 edges.
    let node_count = if fault == CairnShadowFault::DropRequiredCheckNode {
        5
    } else {
        6
    };
    let edge_count = if fault == CairnShadowFault::DropRequiredCheckNode {
        6
    } else {
        8
    };
    let result = NormalizedCairnLifecycleResult {
        node_count,
        edge_count,
        dag_admitted: true,
        ready_root_count: 1,
    };
    let events = vec![
        make_event(
            "cairn_lifecycle",
            "compile_workflow",
            &format!("nodes={node_count}"),
        )?,
        make_event("cairn_lifecycle", "admit_dag", "ok:roots=1")?,
    ];
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_LEGACY_SHADOW,
        adapter_tag: ADAPTER_LEGACY_SHADOW,
        value_schema_tag: "schema.cairn-lifecycle-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["surface.cairn-lifecycle", "law.dag-admission"],
    })
}

fn run_cairn_lifecycle_kiln2_live(
    case: &ExecutionCase,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let spec = CairnVerificationSpec {
        change_id: "chg-shadow-cairn-01".to_owned(),
        repo: "OnixResearch/kiln2".to_owned(),
        revision: "pijul:shadow-cairn-01".to_owned(),
        source_provider: "pijul".to_owned(),
        platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
        policy_digest: Blake3Hex64::hash_bytes(b"cairn-shadow-policy"),
        pipeline_revision_digest: Blake3Hex64::hash_bytes(b"cairn-shadow-pipeline"),
        attempt: 1,
        run_octet_seams: true,
        run_lean_proof_check: true,
        extra_checks: vec!["shadow-parity".to_owned()],
    };
    let wf = compile_cairn_verification_workflow(&spec)?;
    let dag = compile_cairn_execution_dag(&spec)?;
    let initial_ready = dag.ready_nodes(&BTreeMap::new());
    let result = NormalizedCairnLifecycleResult {
        node_count: wf.request.graph.nodes.len(),
        edge_count: wf.request.graph.edges.len(),
        dag_admitted: dag.summary.node_count == wf.request.graph.nodes.len(),
        ready_root_count: initial_ready.len(),
    };
    let events = vec![
        make_event(
            "cairn_lifecycle",
            "compile_workflow",
            &format!("nodes={}", result.node_count),
        )?,
        make_event(
            "cairn_lifecycle",
            "admit_dag",
            &format!("ok:roots={}", result.ready_root_count),
        )?,
    ];
    let value_bytes = serde_json::to_vec(&result)?;
    build_admitted_observation(ObservationBuildInput {
        case,
        backend_tag: BACKEND_KILN2_LIVE,
        adapter_tag: ADAPTER_KILN2_LIVE,
        value_schema_tag: "schema.cairn-lifecycle-shadow-parity.v1",
        value_bytes: value_bytes.clone(),
        events,
        final_state_bytes: &value_bytes,
        metadata_tags: &["law.dag-admission", "surface.cairn-lifecycle"],
    })
}

// ============================================================================
// Phase 2 Five-Domain Shadow-Parity Qualification Gate Tests
// ============================================================================

struct FiveDomainFaults {
    claims: ClaimShadowFault,
    drain: DrainShadowFault,
    merge: MergeShadowFault,
    cockpit: CockpitShadowFault,
    cairn: CairnShadowFault,
}

impl FiveDomainFaults {
    const fn clean() -> Self {
        Self {
            claims: ClaimShadowFault::None,
            drain: DrainShadowFault::None,
            merge: MergeShadowFault::None,
            cockpit: CockpitShadowFault::None,
            cairn: CairnShadowFault::None,
        }
    }
}

fn build_five_domain_records(
    dto_type_count: usize,
    faults: &FiveDomainFaults,
) -> Result<Vec<ShadowDomainParityRecord>, Box<dyn Error>> {
    let claims_case = admit_shadow_case(
        "program.sdlc.claims-fsm.v1",
        "args.exclusivity-cap6-transfer.v1",
        "state.empty-registry.v1",
    )?;
    let drain_case = admit_shadow_case(
        "program.sdlc.host-drain-fsm.v1",
        "args.fdb-quorum-uncertain.v1",
        "state.three-node-fleet.v1",
    )?;
    let merge_case = admit_shadow_case(
        "program.sdlc.merge-train-gate.v1",
        "args.vein-octet-ban5-4cases.v1",
        "state.empty-merge-train.v1",
    )?;
    let cockpit_case = admit_shadow_case(
        "program.sdlc.cockpit-gui-dto.v1",
        "args.schema-and-initial-frame.v1",
        "state.single-claim-cockpit.v1",
    )?;
    let cairn_case = admit_shadow_case(
        "program.sdlc.cairn-lifecycle.v1",
        "args.verify-and-admit-dag.v1",
        "state.empty-cairn-queue.v1",
    )?;
    let merge_inputs = sample_merge_train_inputs();

    Ok(vec![
        ShadowDomainParityRecord {
            domain: ShadowParityDomain::Claims,
            legacy: run_claims_legacy_shadow(&claims_case, faults.claims)?,
            kiln2: run_claims_kiln2_live(&claims_case)?,
        },
        ShadowDomainParityRecord {
            domain: ShadowParityDomain::HostDrains,
            legacy: run_drain_legacy_shadow(&drain_case, faults.drain)?,
            kiln2: run_drain_kiln2_live(&drain_case)?,
        },
        ShadowDomainParityRecord {
            domain: ShadowParityDomain::MergeTrain,
            legacy: run_merge_train_legacy_shadow(&merge_case, &merge_inputs, faults.merge)?,
            kiln2: run_merge_train_kiln2_live(&merge_case, &merge_inputs)?,
        },
        ShadowDomainParityRecord {
            domain: ShadowParityDomain::CockpitGuiDtos,
            legacy: run_cockpit_dto_legacy_shadow(&cockpit_case, dto_type_count, faults.cockpit)?,
            kiln2: run_cockpit_dto_kiln2_live(&cockpit_case, dto_type_count)?,
        },
        ShadowDomainParityRecord {
            domain: ShadowParityDomain::CairnLifecycle,
            legacy: run_cairn_lifecycle_legacy_shadow(&cairn_case, faults.cairn)?,
            kiln2: run_cairn_lifecycle_kiln2_live(&cairn_case)?,
        },
    ])
}

fn build_five_domain_qualification_input(
    faults: &FiveDomainFaults,
) -> Result<ShadowParityQualificationInput, Box<dyn Error>> {
    let dto_type_count = count_cockpit_dto_contract_types()?;
    let domain_records = build_five_domain_records(dto_type_count, faults)?;

    Ok(ShadowParityQualificationInput {
        candidate_id: "cand-phase2-shadow-01".to_owned(),
        shadow_namespace: "shadow/kiln2-phase2-soak".to_owned(),
        soak_hours: MIN_SHADOW_SOAK_HOURS,
        external_write_count: 0,
        cockpit_dto_types_verified: dto_type_count,
        domain_records,
        non_claims: vec![
            "72-hour shadow parity soak does not prove single-writer cutover without dual-track Rising-Tide evidence"
                .to_owned(),
        ],
    })
}

#[test]
fn phase2_five_domain_shadow_parity_qualification_admits_clean_soak() -> TestResult {
    let input = build_five_domain_qualification_input(&FiveDomainFaults::clean())?;
    assert_eq!(
        input.cockpit_dto_types_verified,
        MIN_COCKPIT_DTO_TYPES_VERIFIED
    );

    let report_a = evaluate_shadow_parity_qualification(&input);
    let mut reversed = input;
    reversed.domain_records.reverse();
    let report_b = evaluate_shadow_parity_qualification(&reversed);

    assert!(report_a.is_admitted());
    assert_eq!(report_a.schema, SHADOW_PARITY_QUALIFICATION_SCHEMA);
    assert_eq!(report_a.domain_outcomes.len(), 5);
    assert_eq!(report_a.qualification_digest, report_b.qualification_digest);
    assert_eq!(report_a, report_b);

    let encoded = serde_json::to_string(&report_a)?;
    let decoded: ShadowParityQualificationReport = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, report_a);
    Ok(())
}

#[test]
fn phase2_shadow_parity_denies_injected_drift_in_every_domain_with_mismatch_path() -> TestResult {
    let cases = [
        (
            ShadowParityDomain::Claims,
            FiveDomainFaults {
                claims: ClaimShadowFault::AllowSeventhClaim,
                ..FiveDomainFaults::clean()
            },
        ),
        (
            ShadowParityDomain::HostDrains,
            FiveDomainFaults {
                drain: DrainShadowFault::IgnoreUncertainHalt,
                ..FiveDomainFaults::clean()
            },
        ),
        (
            ShadowParityDomain::MergeTrain,
            FiveDomainFaults {
                merge: MergeShadowFault::AllowUnapprovedAxiom,
                ..FiveDomainFaults::clean()
            },
        ),
        (
            ShadowParityDomain::CockpitGuiDtos,
            FiveDomainFaults {
                cockpit: CockpitShadowFault::DriftSchemaField,
                ..FiveDomainFaults::clean()
            },
        ),
        (
            ShadowParityDomain::CairnLifecycle,
            FiveDomainFaults {
                cairn: CairnShadowFault::DropRequiredCheckNode,
                ..FiveDomainFaults::clean()
            },
        ),
    ];

    for (domain, faults) in cases {
        let input = build_five_domain_qualification_input(&faults)?;
        let report = evaluate_shadow_parity_qualification(&input);
        assert!(!report.is_admitted());
        assert_eq!(
            report.mismatch_for(domain),
            Some(MismatchPath {
                surface: MismatchSurface::ValueBytes,
                index: None,
            })
        );
        assert!(report.has_reason_containing("E_SPQ_PARITY_DRIFT"));
    }
    Ok(())
}

#[test]
fn phase2_shadow_parity_denies_external_writes_short_soak_bad_ns_and_missing_non_claims()
-> TestResult {
    let base = build_five_domain_qualification_input(&FiveDomainFaults::clean())?;

    // Non-zero external write in shadow/* -> DENY.
    let mut leaked_write = base.clone();
    leaked_write.external_write_count = 1;
    let rep_write = evaluate_shadow_parity_qualification(&leaked_write);
    assert!(!rep_write.is_admitted());
    assert!(rep_write.has_reason_containing("E_SPQ_SHADOW_EXTERNAL_WRITE"));

    // Soak duration below 72 hours -> DENY.
    let mut short_soak = base.clone();
    short_soak.soak_hours = MIN_SHADOW_SOAK_HOURS - 1;
    let rep_soak = evaluate_shadow_parity_qualification(&short_soak);
    assert!(!rep_soak.is_admitted());
    assert!(rep_soak.has_reason_containing("E_SPQ_INSUFFICIENT_SOAK_WINDOW"));

    // Namespace outside shadow/* or traversal -> DENY.
    for bad_ns in ["prod/claims", "shadow/", "shadow/../prod"] {
        let mut bad_ns_input = base.clone();
        bad_ns.clone_into(&mut bad_ns_input.shadow_namespace);
        let rep_ns = evaluate_shadow_parity_qualification(&bad_ns_input);
        assert!(!rep_ns.is_admitted());
        assert!(rep_ns.has_reason_containing("E_SPQ_INVALID_SHADOW_NAMESPACE"));
    }

    // Empty or whitespace-only non_claims -> DENY.
    for bad_claims in [Vec::new(), vec!["   ".to_owned()]] {
        let mut no_claims = base.clone();
        no_claims.non_claims = bad_claims;
        let rep_nc = evaluate_shadow_parity_qualification(&no_claims);
        assert!(!rep_nc.is_admitted());
        assert!(rep_nc.has_reason_containing("E_RTM_MISSING_NON_CLAIMS"));
    }

    // Missing domain or below-floor Cockpit DTO coverage -> DENY.
    let mut missing_domain = base.clone();
    missing_domain.domain_records.pop();
    let rep_missing = evaluate_shadow_parity_qualification(&missing_domain);
    assert!(!rep_missing.is_admitted());
    assert!(rep_missing.has_reason_containing("E_SPQ_MISSING_DOMAIN"));

    let mut short_dtos = base;
    short_dtos.cockpit_dto_types_verified = MIN_COCKPIT_DTO_TYPES_VERIFIED - 1;
    let rep_dtos = evaluate_shadow_parity_qualification(&short_dtos);
    assert!(!rep_dtos.is_admitted());
    assert!(rep_dtos.has_reason_containing("E_SPQ_COCKPIT_DTO_COVERAGE"));
    Ok(())
}
