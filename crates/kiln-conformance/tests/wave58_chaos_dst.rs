#![forbid(unsafe_code)]

//! Wave 58 Deterministic Chaos & Differential Execution Suite (`wave58_chaos_dst`).
//!
//! Fast (`<2s`), 100% deterministic, seeded fault-injection & differential-oracle
//! conformance suite exercising `differential-execution-core`, `durable-file-publication`,
//! `kiln-aspen-actors`, `kiln-domain`, `kiln-lattice-compiler::autonomous_fsm`, and
//! `kiln-forge-radicle`.
//!
//! Sections:
//! 1. Multi-Raft Actor vs Pure Domain Differential Oracle under Fault Injection (240 seeded schedules).
//! 2. `durable-file-publication` Atomic Symlink Swap Chaos Suite (256 seeded fault schedules).
//! 3. Autonomous Ouroboros FSM + Ban-5 TOCTOU + Worker Timeout/Salvage Differential Matrix (256 seeded traces).
//! 4. Radicle COB Read-Only Ingress & Secret-Screen Adversarial Chaos (240 seeded adversarial cases).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, Attribution, CanonicalValue, CaseDraft, ChaosControlBinding,
    ComparisonReport, ComparisonVerdict, EntropyBinding, ExecutionCase, GenerationStop,
    GeneratorProfile, Identity, MetamorphicVerdict, MismatchPath, MismatchSurface,
    NormalizedObservation, ObservationBounds, ObservationProfiles, OptionalOutcome,
    OracleClassification, OracleFixture, OracleReport, ReplayArtifact, ReplayContext, ReplayError,
    ResourceOutcome, SemanticEvent, admit_case, admit_independent_backends, admit_observation,
    build_replay_artifact, check_metamorphic_relation, classify_with_oracle, compare_pairwise,
    generate_cases, validate_replay,
};
use durable_file_publication::core::{
    Classification, ClassificationError, CleanupDisposition, DurabilityAcknowledgmentDisposition,
    DurabilityMode, IntermediateDurabilityObservation, OperationPhase, PhaseObservation,
    PrimaryFailure, PublicationDisposition, ReplacementMode, RequestIssue,
    SymlinkPublicationRequest, classify_symlink_publication,
};
use durable_file_publication::shell::{
    MechanicalIoFailure, RenameDisposition, StageCreateDisposition, StageNameSource,
    SymlinkPublicationIo, durability_acknowledgment, publish_symlink,
};
use kiln_aspen_actors::{
    ActorError, PartitionTransportFrame, SdlcCommand, SdlcDataspaceActor, SdlcTransitionOutcome,
    SdlcTransitionReceipt,
};
use kiln_domain::claims::MAX_NARROW_LEASE_MS;
use kiln_domain::{
    Blake3Hex64, ClaimError, ClaimId, ClaimLease, ClaimRegistry, ClaimRequest, ClaimScope,
    HolderId, MAX_WHOLE_REPO_LEASE_MS, MergeGateVerdict, MergeTrainEntry, MergeTrainInput,
    NegativeDenyReceipt, ProofCertReceipt, SECURITY_GATE_FILES, STRICT_LEAN_AXIOMS,
    VeinDriftFinding, evaluate_merge_gate,
};
use kiln_forge_radicle::{
    CobRecord, MAX_COB_PAYLOAD_BYTES, MAX_RADICLE_PAYLOAD_BYTES, PublicationAuthorization,
    RadicleCobEvent, RadicleEventKind, RadicleEventPayload, RadicleForgeError,
    RadicleMutationCommand, RadiclePatchEvent, VcsDigest, VcsModelError, VcsStateError,
    authorize_publication, translate_radicle_json, validate_radicle_cob_record,
};
use kiln_lattice_compiler::autonomous_fsm::{
    AGY_BUDGET_COMPLEX_SECS, AGY_BUDGET_MAX_SECS, AGY_BUDGET_MIN_SECS, AGY_BUDGET_RETRY_STEP_SECS,
    AGY_BUDGET_SMALL_SECS, AGY_BUDGET_STANDARD_SECS, AGY_SELF_HEAL_BUDGET_SECS, AgyEffort,
    AgyTimeoutDecision, AgyTurnBudget, AgyTurnBudgetInput, CODE_SELF_HEAL_MAX_ATTEMPTS,
    CanaryMetricPolicy, CanarySample, CanaryVerdict, FailureClass, HillclimbAcceptancePolicy,
    HillclimbAfterObservation, HillclimbGateVerdict, ProofCarryingCard, WorkerAction,
    can_enter_ban5_queue, classify_worker_failure, evaluate_agy_timeout_salvage,
    evaluate_canary_gate, evaluate_hillclimb_acceptance, next_worker_action, plan_agy_turn_budget,
    should_quarantine,
};
use serde::Serialize;

type TestResult = Result<(), Box<dyn Error>>;

const MULTIRAFT_SCHEDULE_COUNT: u32 = 240;
const SYMLINK_SCHEDULE_COUNT: u32 = 256;
const AUTONOMOUS_TRACE_COUNT: u32 = 256;
const RADICLE_ADVERSARIAL_COUNT: u32 = 240;

const BACKEND_MULTIRAFT_ACTOR: &str = "backend.kiln2-aspen-multiraft-actor.v1";
const ADAPTER_MULTIRAFT_ACTOR: &str = "adapter.kiln2-aspen-multiraft-actor.v1";
const BACKEND_PURE_DOMAIN: &str = "backend.kiln2-pure-domain-ref.v1";
const ADAPTER_PURE_DOMAIN: &str = "adapter.kiln2-pure-domain-ref.v1";
const BACKEND_SYMLINK_SHELL: &str = "backend.durable-file-publication-shell.v1";
const ADAPTER_SYMLINK_SHELL: &str = "adapter.durable-file-publication-shell.v1";
const BACKEND_SYMLINK_ORACLE: &str = "backend.symlink-reference-oracle.v1";
const ADAPTER_SYMLINK_ORACLE: &str = "adapter.symlink-reference-oracle.v1";
const BACKEND_FSM_IMPL: &str = "backend.kiln-lattice-autonomous-fsm.v1";
const ADAPTER_FSM_IMPL: &str = "adapter.kiln-lattice-autonomous-fsm.v1";
const BACKEND_FSM_ORACLE: &str = "backend.autonomous-fsm-reference-oracle.v1";
const ADAPTER_FSM_ORACLE: &str = "adapter.autonomous-fsm-reference-oracle.v1";
const BACKEND_RADICLE_IMPL: &str = "backend.kiln-forge-radicle-ingress.v1";
const ADAPTER_RADICLE_IMPL: &str = "adapter.kiln-forge-radicle-ingress.v1";
const BACKEND_RADICLE_ORACLE: &str = "backend.radicle-reference-oracle.v1";
const ADAPTER_RADICLE_ORACLE: &str = "adapter.radicle-reference-oracle.v1";
const BACKEND_ORACLE_FIXTURE: &str = "backend.wave58-external-oracle.v1";
const ADAPTER_ORACLE_FIXTURE: &str = "adapter.wave58-external-oracle.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn err_msg(msg: impl Into<String>) -> Box<dyn Error> {
    msg.into().into()
}

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(domain, parts).map_err(err_box)
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    derive_id(b"kiln2.wave58.chaos-dst.tag.v1", &[tag.as_bytes()])
}

fn make_event(
    class: &str,
    operation: &str,
    payload: &[u8],
) -> Result<SemanticEvent, Box<dyn Error>> {
    Ok(SemanticEvent {
        class: tag_id(class)?,
        operation: tag_id(operation)?,
        payload: derive_id(b"kiln2.wave58.chaos-dst.payload.v1", &[payload])?,
    })
}

fn admit_wave58_case(
    program_tag: &str,
    args_bytes: &[u8],
    init_tag: &str,
) -> Result<ExecutionCase, Box<dyn Error>> {
    admit_case(CaseDraft {
        program: Some(tag_id(program_tag)?),
        arguments: Some(derive_id(b"kiln2.wave58.case.args.v1", &[args_bytes])?),
        initial_state: Some(tag_id(init_tag)?),
        effects: Some(tag_id("effects.deterministic-seeded-chaos.v1")?),
        backend_cohort: Some(tag_id("cohort.wave58-chaos-dst.v1")?),
        runtime_cohort: Some(tag_id("runtime.inproc-deterministic.v1")?),
        resources: Some(tag_id("resources.bounded-wave58.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.wave58-diff.v1")?),
        normalization: Some(tag_id("normalization.canonical-json-events.v1")?),
    })
    .map_err(err_box)
}

fn wave58_bounds() -> Result<ObservationBounds, Box<dyn Error>> {
    ObservationBounds::new(128, 65_536, 32).map_err(err_box)
}

struct ObsSpec<'a> {
    case: &'a ExecutionCase,
    backend: &'a str,
    adapter: &'a str,
    schema: &'a str,
    value_bytes: Vec<u8>,
    events: Vec<SemanticEvent>,
    final_state_bytes: &'a [u8],
    metadata: &'a [&'a str],
}

fn build_observation(spec: ObsSpec<'_>) -> Result<AdmittedObservation, Box<dyn Error>> {
    let mut set_metadata = Vec::with_capacity(spec.metadata.len());
    for m in spec.metadata {
        set_metadata.push(tag_id(m)?);
    }
    let obs = NormalizedObservation {
        case: spec.case.identity(),
        profiles: ObservationProfiles::from(spec.case.profiles()),
        backend_implementation: tag_id(spec.backend)?,
        adapter_implementation: tag_id(spec.adapter)?,
        value: CanonicalValue {
            schema: tag_id(spec.schema)?,
            bytes: spec.value_bytes,
        },
        events: spec.events,
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: derive_id(b"kiln2.wave58.final-state.v1", &[spec.final_state_bytes])?,
        set_metadata,
    };
    admit_observation(spec.case, obs, wave58_bounds()?).map_err(err_box)
}

fn verify_pair_and_replay(
    case: &ExecutionCase,
    left: &AdmittedObservation,
    right: &AdmittedObservation,
    seed_id: Identity,
    schedule_id: Identity,
) -> Result<ReplayArtifact, Box<dyn Error>> {
    admit_independent_backends(Some(left), Some(right)).map_err(err_box)?;
    let report: ComparisonReport = compare_pairwise(left, right);
    assert_eq!(report.verdict, ComparisonVerdict::Agreement);
    assert_eq!(report.mismatch, None);
    assert_eq!(report.attribution, Attribution::Unattributed);

    let expected_obs = NormalizedObservation {
        backend_implementation: tag_id(BACKEND_ORACLE_FIXTURE)?,
        adapter_implementation: tag_id(ADAPTER_ORACLE_FIXTURE)?,
        ..right.observation().clone()
    };
    let fixture = OracleFixture {
        case: case.identity(),
        normalization: case.profiles().normalization,
        expected: admit_observation(case, expected_obs, wave58_bounds()?).map_err(err_box)?,
    };
    let oracle_report: OracleReport =
        classify_with_oracle(left, right, &fixture).map_err(err_box)?;
    assert_eq!(oracle_report.left, OracleClassification::ExactMatch);
    assert_eq!(oracle_report.right, OracleClassification::ExactMatch);

    let ctx = ReplayContext {
        case: case.identity(),
        adapter_contract: case.profiles().adapter_contract,
        backend_cohort: case.profiles().backend_cohort,
        runtime_cohort: case.profiles().runtime_cohort,
        resources: case.profiles().resources,
        normalization: case.profiles().normalization,
        left_backend: left.observation().backend_implementation,
        right_backend: right.observation().backend_implementation,
    };
    let binding = ChaosControlBinding {
        guest_artifact: tag_id("guest.kiln2-wave58-chaos-dst.v1")?,
        seed: seed_id,
        schedule: schedule_id,
        snapshot: left.observation().final_state,
        case: case.identity(),
    };
    let binding_id = binding.identity().map_err(err_box)?;
    assert_eq!(
        Identity::from_hex(&binding_id.to_hex()).map_err(err_box)?,
        binding_id
    );

    let artifact = build_replay_artifact(
        ctx,
        EntropyBinding::Declared(vec![seed_id, schedule_id, binding_id]),
        left,
        right,
        report,
    )
    .map_err(err_box)?;
    validate_replay(&artifact, ctx).map_err(err_box)?;
    Ok(artifact)
}

// ============================================================================
// Seeded Deterministic PRNG (splitmix64 + xorshift64*)
// ============================================================================

#[derive(Clone, Debug)]
struct DetRng {
    state: u64,
}

impl DetRng {
    const fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let mixed = z ^ (z >> 31);
        let state = if mixed == 0 {
            0xD1B5_4A32_D192_ED03
        } else {
            mixed
        };
        Self { state }
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        let mut acc = 0x517C_C1B7_2722_0A95_u64;
        for (idx, &b) in bytes.iter().enumerate() {
            let shift = u32::try_from((idx % 8) * 8).unwrap_or(0);
            acc ^= u64::from(b).wrapping_shl(shift);
            acc = acc.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(13);
        }
        Self::new(acc)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        let u = u64::try_from(upper).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % u).unwrap_or(0)
    }

    const fn chance(&mut self, pct: u64) -> bool {
        (self.next_u64() % 100) < pct
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.range_usize(items.len()))
    }
}

// ============================================================================
// Section 1: Multi-Raft Actor vs Pure Domain Differential Oracle (240 Schedules)
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum StepTag {
    OkClaimAcquired,
    OkClaimTouched,
    OkClaimRenewed,
    OkClaimTransferred,
    OkClaimReleased,
    OkMergeRecorded,
    ErrEmptyScopes,
    ErrSecretScreen,
    ErrWholeRequiresForce,
    ErrLeaseExceedsCap,
    ErrHolderCap,
    ErrScopeConflict,
    ErrNotFound,
    ErrStaleFence,
    ErrWholeRenewalDenied,
    ErrInvalidHostTransfer,
    ErrInvalidField,
    ErrTimeRegression,
    ErrEmptyMergeId,
    ErrOther,
}

const fn classify_actor_outcome(res: &Result<SdlcTransitionReceipt, ActorError>) -> StepTag {
    match res {
        Ok(rcpt) => match &rcpt.outcome {
            SdlcTransitionOutcome::ClaimAcquired(_) => StepTag::OkClaimAcquired,
            SdlcTransitionOutcome::ClaimTouched(_) => StepTag::OkClaimTouched,
            SdlcTransitionOutcome::ClaimRenewed(_) => StepTag::OkClaimRenewed,
            SdlcTransitionOutcome::ClaimTransferred(_) => StepTag::OkClaimTransferred,
            SdlcTransitionOutcome::ClaimReleased(_) => StepTag::OkClaimReleased,
            SdlcTransitionOutcome::MergeVerdictRecorded(_) => StepTag::OkMergeRecorded,
            _ => StepTag::ErrOther,
        },
        Err(ActorError::Claim(ce)) => classify_claim_error(ce),
        Err(ActorError::EmptyMergeVerdictChangeId) => StepTag::ErrEmptyMergeId,
        Err(_) => StepTag::ErrOther,
    }
}

const fn classify_claim_error(ce: &ClaimError) -> StepTag {
    match ce {
        ClaimError::EmptyScopes => StepTag::ErrEmptyScopes,
        ClaimError::SecretScreenViolation => StepTag::ErrSecretScreen,
        ClaimError::WholeRepoRequiresForceAndReason => StepTag::ErrWholeRequiresForce,
        ClaimError::LeaseExceedsCap { .. } => StepTag::ErrLeaseExceedsCap,
        ClaimError::HolderClaimCapExceeded { .. } => StepTag::ErrHolderCap,
        ClaimError::ScopeConflict { .. } => StepTag::ErrScopeConflict,
        ClaimError::NotFound(_) => StepTag::ErrNotFound,
        ClaimError::StaleFence { .. } => StepTag::ErrStaleFence,
        ClaimError::WholeRepoRenewalDenied(_) => StepTag::ErrWholeRenewalDenied,
        ClaimError::InvalidHostTransfer => StepTag::ErrInvalidHostTransfer,
        ClaimError::InvalidField(_) => StepTag::ErrInvalidField,
        ClaimError::TimeRegression { .. } => StepTag::ErrTimeRegression,
    }
}

#[derive(Default)]
struct PureDomainRef {
    claims: ClaimRegistry,
    merge_verdicts: BTreeMap<String, MergeGateVerdict>,
}

impl PureDomainRef {
    fn apply(&mut self, cmd: &SdlcCommand) -> StepTag {
        match cmd {
            SdlcCommand::AcquireClaim(req) => match self.claims.claim(req.clone()) {
                Ok(_) => StepTag::OkClaimAcquired,
                Err(ref e) => classify_claim_error(e),
            },
            SdlcCommand::RecordTouched {
                claim_id,
                expected_fence,
                units,
            } => match self
                .claims
                .record_touched(claim_id, *expected_fence, units.clone())
            {
                Ok(_) => StepTag::OkClaimTouched,
                Err(ref e) => classify_claim_error(e),
            },
            SdlcCommand::RenewClaim {
                claim_id,
                expected_fence,
                extend_ms,
                now_ms,
            } => match self
                .claims
                .renew(claim_id, *expected_fence, *extend_ms, *now_ms)
            {
                Ok(_) => StepTag::OkClaimRenewed,
                Err(ref e) => classify_claim_error(e),
            },
            SdlcCommand::TransferClaimHost {
                claim_id,
                expected_fence,
                destination_host,
            } => match self
                .claims
                .transfer_host(claim_id, *expected_fence, destination_host)
            {
                Ok(_) => StepTag::OkClaimTransferred,
                Err(ref e) => classify_claim_error(e),
            },
            SdlcCommand::ReleaseClaim {
                claim_id,
                expected_fence,
            } => match self.claims.release(claim_id, *expected_fence) {
                Ok(_) => StepTag::OkClaimReleased,
                Err(ref e) => classify_claim_error(e),
            },
            SdlcCommand::RecordMergeVerdict(v) => {
                if v.change_id.trim().is_empty() {
                    return StepTag::ErrEmptyMergeId;
                }
                self.merge_verdicts.insert(v.change_id.clone(), v.clone());
                StepTag::OkMergeRecorded
            }
            _ => StepTag::ErrOther,
        }
    }

    fn canonical_summary(&self) -> DomainSummary {
        DomainSummary {
            current_fence: self.claims.current_fence(),
            active_claims: self.claims.active_claims().cloned().collect(),
            merge_verdicts: self.merge_verdicts.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct DomainSummary {
    current_fence: u64,
    active_claims: Vec<ClaimLease>,
    merge_verdicts: BTreeMap<String, MergeGateVerdict>,
}

struct ReplicatedEnvelope {
    log_index: usize,
    command: SdlcCommand,
    transport_frame: Option<PartitionTransportFrame>,
}

struct MultiRaftReplica {
    actor: SdlcDataspaceActor,
    applied_index: usize,
    partitioned: bool,
    crashed: bool,
    pending_frames: Vec<ReplicatedEnvelope>,
}

struct MultiRaftCluster {
    replicas: [MultiRaftReplica; 3],
    leader_idx: usize,
    committed_log: Vec<SdlcCommand>,
    partitions_injected: u32,
    frames_dropped_or_reordered: u32,
    node_restarts: u32,
    clock_skew_events: u32,
}

const REPLICATED_ACTOR_ID: &str = "kiln2-multiraft-sdlc-actor";

impl MultiRaftCluster {
    fn new(cluster_id: &str) -> Result<Self, Box<dyn Error>> {
        let make = || -> Result<MultiRaftReplica, Box<dyn Error>> {
            Ok(MultiRaftReplica {
                actor: SdlcDataspaceActor::new(cluster_id, REPLICATED_ACTOR_ID, 1)
                    .map_err(err_box)?,
                applied_index: 0,
                partitioned: false,
                crashed: false,
                pending_frames: Vec::new(),
            })
        };
        Ok(Self {
            replicas: [make()?, make()?, make()?],
            leader_idx: 0,
            committed_log: Vec::new(),
            partitions_injected: 0,
            frames_dropped_or_reordered: 0,
            node_restarts: 0,
            clock_skew_events: 0,
        })
    }

    fn inject_fault_phase(&mut self, rng: &mut DetRng) -> Result<(), Box<dyn Error>> {
        let victim = (self.leader_idx + 1 + rng.range_usize(2)) % 3;
        if rng.chance(35)
            && let Some(rep) = self.replicas.get_mut(victim)
        {
            rep.partitioned = !rep.partitioned;
            if rep.partitioned {
                self.partitions_injected = self.partitions_injected.saturating_add(1);
            }
        }
        if rng.chance(25)
            && let Some(rep) = self.replicas.get_mut(victim)
        {
            rep.crashed = true;
            rep.pending_frames.clear();
            self.node_restarts = self.node_restarts.saturating_add(1);
        }
        if rng.chance(20) {
            // Leader failover to a healthy replica that catches up from the committed log.
            let next_leader = (self.leader_idx + 1) % 3;
            self.catchup_replica(next_leader)?;
            self.leader_idx = next_leader;
        }
        Ok(())
    }

    fn catchup_replica(&mut self, idx: usize) -> Result<(), Box<dyn Error>> {
        let cluster_id = self
            .replicas
            .get(self.leader_idx)
            .map(|r| r.actor.partitions().cluster_id().to_owned())
            .ok_or_else(|| err_msg("missing leader replica"))?;
        let Some(rep) = self.replicas.get_mut(idx) else {
            return Err(err_msg("invalid replica index"));
        };
        if rep.crashed {
            rep.actor =
                SdlcDataspaceActor::new(&cluster_id, REPLICATED_ACTOR_ID, 1).map_err(err_box)?;
            rep.applied_index = 0;
            rep.crashed = false;
            rep.pending_frames.clear();
        }
        rep.partitioned = false;
        while rep.applied_index < self.committed_log.len() {
            if let Some(cmd) = self.committed_log.get(rep.applied_index) {
                let _ = rep.actor.apply(cmd.clone());
            }
            rep.applied_index = rep.applied_index.saturating_add(1);
        }
        Ok(())
    }

    fn propose_and_replicate(
        &mut self,
        cmd: &SdlcCommand,
        rng: &mut DetRng,
    ) -> Result<(StepTag, u64), Box<dyn Error>> {
        let leader = self
            .replicas
            .get_mut(self.leader_idx)
            .ok_or_else(|| err_msg("missing leader"))?;
        let prev_fence = leader.actor.claims().current_fence();
        let res = leader.actor.apply(cmd.clone());
        let tag = classify_actor_outcome(&res);
        let new_fence = leader.actor.claims().current_fence();
        assert!(
            new_fence >= prev_fence,
            "monotonic fence regression: {new_fence} < {prev_fence}"
        );
        let frame = match &res {
            Ok(rcpt) => Some(
                leader
                    .actor
                    .encode_receipt_transport_frame(rcpt)
                    .map_err(err_box)?,
            ),
            Err(_) => None,
        };
        let log_index = self.committed_log.len();
        self.committed_log.push(cmd.clone());
        leader.applied_index = self.committed_log.len();

        for idx in 0..3 {
            if idx == self.leader_idx {
                continue;
            }
            let Some(rep) = self.replicas.get_mut(idx) else {
                continue;
            };
            if rep.crashed || rep.partitioned {
                self.frames_dropped_or_reordered =
                    self.frames_dropped_or_reordered.saturating_add(1);
                continue;
            }
            if rng.chance(30) {
                // Buffer for out-of-order delivery or transient drop.
                self.frames_dropped_or_reordered =
                    self.frames_dropped_or_reordered.saturating_add(1);
                if rng.chance(60) {
                    rep.pending_frames.push(ReplicatedEnvelope {
                        log_index,
                        command: cmd.clone(),
                        transport_frame: frame.clone(),
                    });
                }
            } else {
                if let Some(ref f) = frame {
                    rep.actor.validate_transport_frame(f).map_err(err_box)?;
                }
                if rep.applied_index == log_index {
                    let _ = rep.actor.apply(cmd.clone());
                    rep.applied_index = rep.applied_index.saturating_add(1);
                }
            }
        }
        Ok((tag, new_fence))
    }

    fn deliver_reordered_frames(&mut self, rng: &mut DetRng) -> Result<(), Box<dyn Error>> {
        for idx in 0..3 {
            let Some(rep) = self.replicas.get_mut(idx) else {
                continue;
            };
            if rep.crashed || rep.partitioned || rep.pending_frames.is_empty() {
                continue;
            }
            if rep.pending_frames.len() >= 2 && rng.chance(50) {
                rep.pending_frames.reverse();
            }
            let buffered = std::mem::take(&mut rep.pending_frames);
            let mut deferred = Vec::new();
            for env in buffered {
                if let Some(ref frame) = env.transport_frame {
                    rep.actor.validate_transport_frame(frame).map_err(err_box)?;
                }
                if env.log_index == rep.applied_index {
                    let _ = rep.actor.apply(env.command);
                    rep.applied_index = rep.applied_index.saturating_add(1);
                } else if env.log_index > rep.applied_index {
                    deferred.push(env);
                }
            }
            rep.pending_frames = deferred;
        }
        Ok(())
    }

    fn heal_and_verify_quorum_parity(&mut self) -> Result<DomainSummary, Box<dyn Error>> {
        for idx in 0..3 {
            self.catchup_replica(idx)?;
        }
        let s0 = self
            .replicas
            .first()
            .ok_or_else(|| err_msg("missing node 0"))?
            .actor
            .snapshot();
        let s1 = self
            .replicas
            .get(1)
            .ok_or_else(|| err_msg("missing node 1"))?
            .actor
            .snapshot();
        let s2 = self
            .replicas
            .get(2)
            .ok_or_else(|| err_msg("missing node 2"))?
            .actor
            .snapshot();
        assert_eq!(s0.state_digest, s1.state_digest);
        assert_eq!(s1.state_digest, s2.state_digest);
        assert_eq!(s0.current_fence, s1.current_fence);
        assert_eq!(s1.current_fence, s2.current_fence);
        assert_eq!(s0.active_claims, s1.active_claims);
        assert_eq!(s1.active_claims, s2.active_claims);
        assert_eq!(s0.merge_verdicts, s1.merge_verdicts);
        assert_eq!(s1.merge_verdicts, s2.merge_verdicts);

        // Verify snapshot hydration parity (crash-restart from durable snapshot).
        let min_seq = self
            .replicas
            .first()
            .ok_or_else(|| err_msg("missing node 0"))?
            .actor
            .claims()
            .next_seq();
        let hydrated = SdlcDataspaceActor::from_snapshot(&s0, min_seq).map_err(err_box)?;
        let hs = hydrated.snapshot();
        assert_eq!(hs.current_fence, s0.current_fence);
        assert_eq!(hs.active_claims, s0.active_claims);
        assert_eq!(hs.merge_verdicts, s0.merge_verdicts);

        Ok(DomainSummary {
            current_fence: s0.current_fence,
            active_claims: s0.active_claims,
            merge_verdicts: s0.merge_verdicts,
        })
    }
}

fn make_scope(target: &str, unit: &str) -> ClaimScope {
    ClaimScope {
        target: target.to_owned(),
        unit: unit.to_owned(),
    }
}

fn build_seeded_merge_input(rng: &mut DetRng, step: usize, seed_seq: u32) -> MergeTrainInput {
    let sec_file = rng
        .pick(&SECURITY_GATE_FILES)
        .copied()
        .unwrap_or("claims.rs");
    let changed_path = format!("crates/kiln-domain/src/{sec_file}");
    let pass_ban5 = rng.chance(55);
    let pass_octet = rng.chance(75);
    let has_drift = rng.chance(25);
    let negative_deny_receipts = if pass_ban5 {
        vec![NegativeDenyReceipt {
            target_file: changed_path.clone(),
            test_name: format!("neg_deny_{seed_seq}_{step}"),
            rejected_as_expected: true,
            receipt_digest: Blake3Hex64::hash_bytes(format!("rcpt-{seed_seq}-{step}").as_bytes()),
        }]
    } else if rng.chance(50) {
        vec![NegativeDenyReceipt {
            target_file: changed_path.clone(),
            test_name: format!("neg_deny_bad_{seed_seq}_{step}"),
            rejected_as_expected: false,
            receipt_digest: Blake3Hex64::hash_bytes(b"bad"),
        }]
    } else {
        Vec::new()
    };
    let drift_findings = if has_drift {
        vec![VeinDriftFinding {
            symbol: "kiln_domain::claims::ClaimRegistry".to_owned(),
            strictly_weaker: true,
            has_concrete_witness: true,
        }]
    } else {
        Vec::new()
    };
    let proof_receipts = vec![ProofCertReceipt {
        cert_file: "EquivCerts.lean".to_owned(),
        cert_blake3: Blake3Hex64::hash_bytes(b"cert"),
        audit_blake3: Blake3Hex64::hash_bytes(b"audit"),
        passed: true,
        axiom_audit_passed: true,
        verified_theorem_count: 3,
        used_axioms: STRICT_LEAN_AXIOMS.map(ToOwned::to_owned).to_vec(),
    }];
    MergeTrainInput {
        entry: MergeTrainEntry {
            change_id: format!("chg-{seed_seq}-{step}"),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: Blake3Hex64::hash_bytes(format!("head-{seed_seq}-{step}").as_bytes()),
            priority: 100,
        },
        changed_files: vec![changed_path],
        octet_seams_passed: pass_octet,
        drift_findings,
        proof_receipts,
        negative_deny_receipts,
    }
}

fn generate_acquire_claim_cmd(
    rng: &mut DetRng,
    clock_ms: &mut u64,
    skew_counter: &mut u32,
    step: usize,
) -> SdlcCommand {
    const SESSIONS: [&str; 4] = ["sess-a", "sess-b", "sess-c", "sess-d"];
    const HOSTS: [&str; 3] = ["host-alpha", "host-beta", "host-gamma"];
    const UNITS: [&str; 6] = [
        "crates/kiln-domain",
        "crates/kiln-aspen-actors",
        "crates/kiln-cli",
        "crates/kiln-projections",
        "crates/kiln-forge-radicle",
        ".",
    ];
    let skew_back = rng.chance(15) && *clock_ms > 5_000;
    let now_ms = if skew_back {
        *skew_counter = skew_counter.saturating_add(1);
        clock_ms.saturating_sub(250)
    } else {
        let delta = 50 + (rng.next_u64() % 4_000);
        *clock_ms = clock_ms.saturating_add(delta);
        *clock_ms
    };
    let unit = rng.pick(&UNITS).copied().unwrap_or("crates/kiln-domain");
    let is_whole = unit == ".";
    let force_whole = is_whole && rng.chance(60);
    let lease_ms = if rng.chance(12) {
        MAX_NARROW_LEASE_MS.saturating_add(1)
    } else if is_whole {
        MAX_WHOLE_REPO_LEASE_MS
    } else {
        60_000
    };
    let scopes = if rng.chance(8) {
        BTreeSet::new()
    } else {
        BTreeSet::from([make_scope("OnixResearch/kiln2", unit)])
    };
    let purpose = if rng.chance(8) {
        format!("leak {}{}", "ghp_", "Ab12Cd34Ef56".repeat(3))
    } else {
        format!("wave58 chaos step {step}")
    };
    SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: rng.pick(&SESSIONS).copied().unwrap_or("sess-a").to_owned(),
            host: rng.pick(&HOSTS).copied().unwrap_or("host-alpha").to_owned(),
        },
        scopes,
        purpose,
        lease_ms,
        now_ms,
        force_whole,
        whole_reason: force_whole.then(|| "repo wide formatting wave".to_owned()),
    })
}

fn generate_multiraft_command(
    rng: &mut DetRng,
    domain: &PureDomainRef,
    clock_ms: &mut u64,
    skew_counter: &mut u32,
    step: usize,
    seed_seq: u32,
) -> Result<SdlcCommand, Box<dyn Error>> {
    const HOSTS: [&str; 3] = ["host-alpha", "host-beta", "host-gamma"];
    let active: Vec<ClaimLease> = domain.claims.active_claims().cloned().collect();
    let roll = rng.range_usize(100);
    if roll < 38 || active.is_empty() {
        return Ok(generate_acquire_claim_cmd(
            rng,
            clock_ms,
            skew_counter,
            step,
        ));
    }
    if roll < 54 {
        let lease = rng
            .pick(&active)
            .ok_or_else(|| err_msg("expected active claim"))?;
        let fence = if rng.chance(20) {
            lease.fence.saturating_sub(1)
        } else {
            lease.fence
        };
        let units = BTreeSet::from([
            make_scope("OnixResearch/kiln2", "crates/a"),
            make_scope("OnixResearch/kiln2", "crates/b"),
            make_scope("OnixResearch/kiln2", "crates/c"),
        ]);
        return Ok(SdlcCommand::RecordTouched {
            claim_id: lease.id.clone(),
            expected_fence: fence,
            units,
        });
    }
    if roll < 68 {
        let lease = rng
            .pick(&active)
            .ok_or_else(|| err_msg("expected active claim"))?;
        let fence = if rng.chance(20) {
            lease.fence.saturating_add(7)
        } else {
            lease.fence
        };
        let now_ms = if rng.chance(15) && *clock_ms > 1_000 {
            *skew_counter = skew_counter.saturating_add(1);
            clock_ms.saturating_sub(100)
        } else {
            *clock_ms = clock_ms.saturating_add(500);
            *clock_ms
        };
        return Ok(SdlcCommand::RenewClaim {
            claim_id: lease.id.clone(),
            expected_fence: fence,
            extend_ms: 60_000,
            now_ms,
        });
    }
    if roll < 78 {
        let lease = rng
            .pick(&active)
            .ok_or_else(|| err_msg("expected active claim"))?;
        let dest = rng.pick(&HOSTS).copied().unwrap_or("host-beta").to_owned();
        return Ok(SdlcCommand::TransferClaimHost {
            claim_id: lease.id.clone(),
            expected_fence: lease.fence,
            destination_host: dest,
        });
    }
    if roll < 88 {
        let lease = rng
            .pick(&active)
            .ok_or_else(|| err_msg("expected active claim"))?;
        let id = if rng.chance(15) {
            ClaimId("claim-999999".to_owned())
        } else {
            lease.id.clone()
        };
        return Ok(SdlcCommand::ReleaseClaim {
            claim_id: id,
            expected_fence: lease.fence,
        });
    }
    let merge_input = build_seeded_merge_input(rng, step, seed_seq);
    let verdict = evaluate_merge_gate(&merge_input).map_err(err_box)?;
    Ok(SdlcCommand::RecordMergeVerdict(verdict))
}

fn run_multiraft_schedule(
    seed_seq: u32,
    seed_bytes: &[u8],
    case_identity: Identity,
) -> Result<(u32, u32, u32, u32), Box<dyn Error>> {
    const STEPS_PER_SCHEDULE: usize = 6;
    let mut rng = DetRng::from_bytes(seed_bytes);
    let mut cluster = MultiRaftCluster::new(&format!("kiln2-w58-{seed_seq}"))?;
    let mut domain_ref = PureDomainRef::default();
    let mut clock_ms = 10_000_u64;
    let mut actor_events = Vec::with_capacity(STEPS_PER_SCHEDULE);
    let mut domain_events = Vec::with_capacity(STEPS_PER_SCHEDULE);
    let mut prev_domain_fence = 0_u64;

    for step in 0..STEPS_PER_SCHEDULE {
        cluster.inject_fault_phase(&mut rng)?;
        let cmd = generate_multiraft_command(
            &mut rng,
            &domain_ref,
            &mut clock_ms,
            &mut cluster.clock_skew_events,
            step,
            seed_seq,
        )?;
        let (actor_tag, actor_fence) = cluster.propose_and_replicate(&cmd, &mut rng)?;
        let domain_tag = domain_ref.apply(&cmd);
        let domain_fence = domain_ref.claims.current_fence();
        assert_eq!(actor_tag, domain_tag, "schedule {seed_seq} step {step}");
        assert_eq!(actor_fence, domain_fence, "fence parity {seed_seq}:{step}");
        assert!(domain_fence >= prev_domain_fence);
        prev_domain_fence = domain_fence;

        let ev_payload = serde_json::to_vec(&(step, actor_tag, actor_fence)).map_err(err_box)?;
        actor_events.push(make_event("sdlc.multiraft", "step", &ev_payload)?);
        let dom_payload = serde_json::to_vec(&(step, domain_tag, domain_fence)).map_err(err_box)?;
        domain_events.push(make_event("sdlc.multiraft", "step", &dom_payload)?);
        cluster.deliver_reordered_frames(&mut rng)?;
    }

    let actor_summary = cluster.heal_and_verify_quorum_parity()?;
    let domain_summary = domain_ref.canonical_summary();
    assert_eq!(actor_summary, domain_summary);

    let actor_bytes = serde_json::to_vec(&actor_summary).map_err(err_box)?;
    let domain_bytes = serde_json::to_vec(&domain_summary).map_err(err_box)?;
    let case = admit_wave58_case("prog.multiraft-vs-domain.v1", seed_bytes, "init.empty.v1")?;
    let left = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_MULTIRAFT_ACTOR,
        adapter: ADAPTER_MULTIRAFT_ACTOR,
        schema: "schema.sdlc-domain-summary.v1",
        value_bytes: actor_bytes.clone(),
        events: actor_events,
        final_state_bytes: &actor_bytes,
        metadata: &["fault-injected", "multiraft-3node"],
    })?;
    let right = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_PURE_DOMAIN,
        adapter: ADAPTER_PURE_DOMAIN,
        schema: "schema.sdlc-domain-summary.v1",
        value_bytes: domain_bytes.clone(),
        events: domain_events,
        final_state_bytes: &domain_bytes,
        metadata: &["multiraft-3node", "fault-injected"],
    })?;
    let schedule_id = derive_id(b"kiln2.w58.schedule.v1", &[&seed_seq.to_le_bytes()])?;
    let _artifact = verify_pair_and_replay(&case, &left, &right, case_identity, schedule_id)?;

    // Metamorphic check: clean replay of committed_log produces identical state_digest.
    let mut replay_actor =
        SdlcDataspaceActor::new(&format!("kiln2-w58-{seed_seq}"), REPLICATED_ACTOR_ID, 1)
            .map_err(err_box)?;
    for cmd in &cluster.committed_log {
        let _ = replay_actor.apply(cmd.clone());
    }
    let live_digest = cluster
        .replicas
        .first()
        .ok_or_else(|| err_msg("missing replica 0"))?
        .actor
        .snapshot()
        .state_digest;
    let replay_digest = replay_actor.snapshot().state_digest;
    let verdict = check_metamorphic_relation(
        case.identity(),
        schedule_id,
        Identity::from_bytes(*live_digest.as_bytes()),
        Identity::from_bytes(*replay_digest.as_bytes()),
    );
    assert_eq!(verdict, MetamorphicVerdict::Preserved);

    Ok((
        cluster.partitions_injected,
        cluster.frames_dropped_or_reordered,
        cluster.node_restarts,
        cluster.clock_skew_events,
    ))
}

fn run_multiraft_shard(shard_index: u32) -> TestResult {
    const SHARDS: u32 = 4;
    let per_shard = MULTIRAFT_SCHEDULE_COUNT / SHARDS;
    let generated_batch = generate_cases(GeneratorProfile {
        seed: 0x5801_D1FF_C4A0_5001_u64.wrapping_add(u64::from(shard_index)),
        case_count: per_shard,
        maximum_input_bytes: 32,
        shrink_limit: 8,
        schema: tag_id("schema.multiraft-schedule.v1")?,
        relation: tag_id("relation.replay-digest-invariance.v1")?,
    })
    .map_err(err_box)?;
    assert_eq!(generated_batch.stop, GenerationStop::CaseLimit);
    assert_eq!(generated_batch.cases.len(), usize::try_from(per_shard)?);

    let (mut partitions, mut drops, mut restarts, mut skews) = (0_u32, 0_u32, 0_u32, 0_u32);
    for generated in &generated_batch.cases {
        let global_seq = shard_index * per_shard + generated.sequence;
        let (p, d, r, s) =
            run_multiraft_schedule(global_seq, &generated.input, generated.identity)?;
        partitions = partitions.saturating_add(p);
        drops = drops.saturating_add(d);
        restarts = restarts.saturating_add(r);
        skews = skews.saturating_add(s);
    }
    assert!(partitions > 0, "expected injected network partitions");
    assert!(drops > 0, "expected dropped/reordered frames");
    assert!(restarts > 0, "expected simulated node restarts");
    assert!(skews > 0, "expected clock skew / regression probes");
    Ok(())
}

#[test]
fn wave58_multiraft_actor_vs_pure_domain_chaos_shard_0_of_4() -> TestResult {
    run_multiraft_shard(0)
}

#[test]
fn wave58_multiraft_actor_vs_pure_domain_chaos_shard_1_of_4() -> TestResult {
    run_multiraft_shard(1)
}

#[test]
fn wave58_multiraft_actor_vs_pure_domain_chaos_shard_2_of_4() -> TestResult {
    run_multiraft_shard(2)
}

#[test]
fn wave58_multiraft_actor_vs_pure_domain_chaos_shard_3_of_4() -> TestResult {
    run_multiraft_shard(3)
}

#[test]
fn wave58_multiraft_negative_deny_catches_injected_divergence_and_drift() -> TestResult {
    let case = admit_wave58_case("prog.neg-deny-divergence.v1", b"seed-neg", "init.v1")?;
    let good_bytes = br#"{"fence":7,"claims":1}"#.to_vec();
    let bad_bytes = br#"{"fence":6,"claims":1}"#.to_vec();
    let left = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_MULTIRAFT_ACTOR,
        adapter: ADAPTER_MULTIRAFT_ACTOR,
        schema: "schema.sdlc-domain-summary.v1",
        value_bytes: good_bytes.clone(),
        events: vec![make_event("sdlc.multiraft", "step", b"ok")?],
        final_state_bytes: &good_bytes,
        metadata: &["neg-deny"],
    })?;
    let right = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_PURE_DOMAIN,
        adapter: ADAPTER_PURE_DOMAIN,
        schema: "schema.sdlc-domain-summary.v1",
        value_bytes: bad_bytes.clone(),
        events: vec![make_event("sdlc.multiraft", "step", b"ok")?],
        final_state_bytes: &bad_bytes,
        metadata: &["neg-deny"],
    })?;
    let report = compare_pairwise(&left, &right);
    assert_eq!(report.verdict, ComparisonVerdict::Divergence);
    assert_eq!(
        report.mismatch,
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );

    let ctx = ReplayContext {
        case: case.identity(),
        adapter_contract: case.profiles().adapter_contract,
        backend_cohort: case.profiles().backend_cohort,
        runtime_cohort: case.profiles().runtime_cohort,
        resources: case.profiles().resources,
        normalization: case.profiles().normalization,
        left_backend: left.observation().backend_implementation,
        right_backend: right.observation().backend_implementation,
    };
    let artifact = build_replay_artifact(ctx, EntropyBinding::NoneRequired, &left, &right, report)
        .map_err(err_box)?;
    let drifted = ReplayContext {
        normalization: tag_id("normalization.drifted.v2")?,
        ..ctx
    };
    assert_eq!(
        validate_replay(&artifact, drifted),
        Err(ReplayError::ProfileDrift)
    );
    assert_eq!(
        build_replay_artifact(ctx, EntropyBinding::Undeclared, &left, &right, report),
        Err(ReplayError::UndeclaredEntropy)
    );
    Ok(())
}

// ============================================================================
// Section 2: `durable-file-publication` Atomic Symlink Swap Chaos (256 Schedules)
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct SymlinkCaps {
    supports_no_replace: bool,
    supports_parent_sync: bool,
}

#[derive(Clone, Copy, Debug)]
struct SymlinkIoFaults {
    fail_rename: bool,
    fail_cleanup: bool,
    fail_sync_parent: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashPoint {
    None,
    AfterRenameBeforeSync,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InitialDestState {
    Absent,
    Existing,
}

#[derive(Clone, Debug)]
struct SymlinkFaultSchedule {
    replacement: ReplacementMode,
    durability: DurabilityMode,
    dest_state: InitialDestState,
    caps: SymlinkCaps,
    collision_limit: usize,
    preexisting_collisions: usize,
    fail_stage_create_at: Option<usize>,
    faults: SymlinkIoFaults,
    crash: CrashPoint,
}

struct ChaosStageNames {
    counter: usize,
}

impl StageNameSource for ChaosStageNames {
    fn next_stage_leaf(&mut self) -> String {
        let idx = self.counter;
        self.counter = self.counter.saturating_add(1);
        format!(".stage-symlink-{idx}")
    }
}

struct ChaosSymlinkFs {
    entries: BTreeMap<String, String>,
    dest_leaf: String,
    new_target: String,
    schedule: SymlinkFaultSchedule,
    create_calls: usize,
    crash_snapshots: Vec<Option<String>>,
}

impl ChaosSymlinkFs {
    fn new(
        dest_leaf: &str,
        old_target: Option<&str>,
        new_target: &str,
        schedule: SymlinkFaultSchedule,
    ) -> Self {
        let mut entries = BTreeMap::new();
        if let Some(old) = old_target {
            entries.insert(dest_leaf.to_owned(), old.to_owned());
        }
        for i in 0..schedule.preexisting_collisions {
            entries.insert(
                format!(".stage-symlink-{i}"),
                "preexisting-collision".to_owned(),
            );
        }
        let mut fs = Self {
            entries,
            dest_leaf: dest_leaf.to_owned(),
            new_target: new_target.to_owned(),
            schedule,
            create_calls: 0,
            crash_snapshots: Vec::new(),
        };
        fs.capture_crash_snapshot();
        fs
    }

    fn capture_crash_snapshot(&mut self) {
        self.crash_snapshots
            .push(self.entries.get(&self.dest_leaf).cloned());
    }

    fn leaked_new_stage_leaves(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(k, v)| k.starts_with(".stage-symlink-") && *v == &self.new_target)
            .map(|(k, _)| k.clone())
            .collect()
    }
}

impl SymlinkPublicationIo for ChaosSymlinkFs {
    fn supports_no_replace(&self) -> bool {
        self.schedule.caps.supports_no_replace
    }

    fn supports_parent_sync(&self) -> bool {
        self.schedule.caps.supports_parent_sync
    }

    fn create_symlink_stage(
        &mut self,
        leaf: &str,
        target: &str,
    ) -> Result<StageCreateDisposition, MechanicalIoFailure> {
        let call_idx = self.create_calls;
        self.create_calls = self.create_calls.saturating_add(1);
        if self.schedule.fail_stage_create_at == Some(call_idx) {
            self.capture_crash_snapshot();
            return Err(MechanicalIoFailure);
        }
        if self.entries.contains_key(leaf) {
            self.capture_crash_snapshot();
            return Ok(StageCreateDisposition::AlreadyExists);
        }
        self.entries.insert(leaf.to_owned(), target.to_owned());
        self.capture_crash_snapshot();
        Ok(StageCreateDisposition::Created)
    }

    fn rename_stage(
        &mut self,
        stage_leaf: &str,
        destination_leaf: &str,
        replacement: ReplacementMode,
    ) -> Result<RenameDisposition, MechanicalIoFailure> {
        if self.schedule.faults.fail_rename {
            self.capture_crash_snapshot();
            return Err(MechanicalIoFailure);
        }
        if replacement == ReplacementMode::NoReplace && self.entries.contains_key(destination_leaf)
        {
            self.capture_crash_snapshot();
            return Ok(RenameDisposition::DestinationExists);
        }
        let Some(staged_target) = self.entries.remove(stage_leaf) else {
            return Err(MechanicalIoFailure);
        };
        // Atomic same-directory rename: destination transitions instantaneously from old to new.
        self.entries
            .insert(destination_leaf.to_owned(), staged_target);
        self.capture_crash_snapshot();
        Ok(RenameDisposition::Committed)
    }

    fn sync_parent(&mut self) -> Result<(), MechanicalIoFailure> {
        self.capture_crash_snapshot();
        if self.schedule.faults.fail_sync_parent
            || self.schedule.crash == CrashPoint::AfterRenameBeforeSync
        {
            Err(MechanicalIoFailure)
        } else {
            Ok(())
        }
    }

    fn cleanup_stage(&mut self, stage_leaf: &str) -> Result<(), MechanicalIoFailure> {
        if self.schedule.faults.fail_cleanup {
            self.capture_crash_snapshot();
            return Err(MechanicalIoFailure);
        }
        let removed = self.entries.remove(stage_leaf).is_some();
        self.capture_crash_snapshot();
        if removed {
            Ok(())
        } else {
            Err(MechanicalIoFailure)
        }
    }
}

fn reference_symlink_oracle(s: &SymlinkFaultSchedule) -> (PublicationDisposition, bool) {
    if s.replacement == ReplacementMode::NoReplace && !s.caps.supports_no_replace {
        return (
            PublicationDisposition::NotCommitted {
                failure: PrimaryFailure::NoReplaceUnsupported,
                cleanup: CleanupDisposition::NotNeeded,
            },
            false,
        );
    }
    if s.durability == DurabilityMode::DurabilityRequired && !s.caps.supports_parent_sync {
        return (
            PublicationDisposition::NotCommitted {
                failure: PrimaryFailure::ParentSyncUnsupported,
                cleanup: CleanupDisposition::NotNeeded,
            },
            false,
        );
    }
    let mut created = false;
    for attempt in 0..s.collision_limit {
        if s.fail_stage_create_at == Some(attempt) {
            return (
                PublicationDisposition::NotCommitted {
                    failure: PrimaryFailure::StageCreate,
                    cleanup: CleanupDisposition::NotNeeded,
                },
                false,
            );
        }
        if attempt >= s.preexisting_collisions {
            created = true;
            break;
        }
    }
    if !created {
        return (
            PublicationDisposition::NotCommitted {
                failure: PrimaryFailure::CollisionExhausted,
                cleanup: CleanupDisposition::NotNeeded,
            },
            false,
        );
    }
    let cleanup = if s.faults.fail_cleanup {
        CleanupDisposition::Failed
    } else {
        CleanupDisposition::Removed
    };
    if s.faults.fail_rename {
        return (
            PublicationDisposition::NotCommitted {
                failure: PrimaryFailure::Rename,
                cleanup,
            },
            false,
        );
    }
    if s.replacement == ReplacementMode::NoReplace && s.dest_state == InitialDestState::Existing {
        return (PublicationDisposition::DestinationExists { cleanup }, false);
    }
    let disp = match s.durability {
        DurabilityMode::VisibilityOnly => PublicationDisposition::CommittedVisibilityOnly,
        DurabilityMode::DurabilityRequired => {
            if s.faults.fail_sync_parent || s.crash == CrashPoint::AfterRenameBeforeSync {
                PublicationDisposition::CommittedDurabilityUnknown
            } else {
                PublicationDisposition::CommittedAndParentSynchronized
            }
        }
    };
    (disp, true)
}

fn generate_symlink_schedule(rng: &mut DetRng) -> SymlinkFaultSchedule {
    let collision_limit = 1 + rng.range_usize(4);
    let preexisting_collisions = rng.range_usize(collision_limit + 2);
    let fail_stage_create_at = if rng.chance(20) {
        Some(rng.range_usize(collision_limit))
    } else {
        None
    };
    SymlinkFaultSchedule {
        replacement: if rng.chance(50) {
            ReplacementMode::Replace
        } else {
            ReplacementMode::NoReplace
        },
        durability: if rng.chance(60) {
            DurabilityMode::DurabilityRequired
        } else {
            DurabilityMode::VisibilityOnly
        },
        dest_state: if rng.chance(65) {
            InitialDestState::Existing
        } else {
            InitialDestState::Absent
        },
        caps: SymlinkCaps {
            supports_no_replace: rng.chance(85),
            supports_parent_sync: rng.chance(85),
        },
        collision_limit,
        preexisting_collisions,
        fail_stage_create_at,
        faults: SymlinkIoFaults {
            fail_rename: rng.chance(22),
            fail_cleanup: rng.chance(18),
            fail_sync_parent: rng.chance(25),
        },
        crash: if rng.chance(15) {
            CrashPoint::AfterRenameBeforeSync
        } else {
            CrashPoint::None
        },
    }
}

fn verify_symlink_diff_oracle(
    seq: u32,
    seed_bytes: &[u8],
    case_id: Identity,
    shell_val: &[u8],
    oracle_val: &[u8],
) -> Result<(), Box<dyn Error>> {
    let case = admit_wave58_case("prog.symlink-publish-chaos.v1", seed_bytes, "init.dir.v1")?;
    let left = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_SYMLINK_SHELL,
        adapter: ADAPTER_SYMLINK_SHELL,
        schema: "schema.symlink-disposition.v1",
        value_bytes: shell_val.to_vec(),
        events: vec![make_event("fs.symlink", "publish", shell_val)?],
        final_state_bytes: shell_val,
        metadata: &["atomic-symlink", "crash-safe"],
    })?;
    let right = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_SYMLINK_ORACLE,
        adapter: ADAPTER_SYMLINK_ORACLE,
        schema: "schema.symlink-disposition.v1",
        value_bytes: oracle_val.to_vec(),
        events: vec![make_event("fs.symlink", "publish", oracle_val)?],
        final_state_bytes: oracle_val,
        metadata: &["crash-safe", "atomic-symlink"],
    })?;
    let sched_id = derive_id(b"kiln2.w58.symlink-sched.v1", &[&seq.to_le_bytes()])?;
    let _artifact = verify_pair_and_replay(&case, &left, &right, case_id, sched_id)?;
    Ok(())
}

fn assert_symlink_schedule_invariants(
    seq: u32,
    seed_bytes: &[u8],
    case_id: Identity,
) -> Result<(), Box<dyn Error>> {
    let mut rng = DetRng::from_bytes(seed_bytes);
    let sched = generate_symlink_schedule(&mut rng);
    let dest_leaf = "current-profile";
    let old_target =
        (sched.dest_state == InitialDestState::Existing).then_some("/mantle/store/old-gen-0001");
    let new_target = "/mantle/store/new-gen-0002";
    let req = SymlinkPublicationRequest {
        destination_leaf: dest_leaf.to_owned(),
        target: new_target.to_owned(),
        collision_attempt_limit: sched.collision_limit,
        replacement: sched.replacement,
        durability: sched.durability,
    };
    let mut fs = ChaosSymlinkFs::new(dest_leaf, old_target, new_target, sched.clone());
    let mut names = ChaosStageNames { counter: 0 };

    let cls: Classification = publish_symlink(&mut fs, &mut names, &req).map_err(err_box)?;
    let reclassified = classify_symlink_publication(&req, &cls.observations).map_err(err_box)?;
    assert_eq!(reclassified, cls);

    let (expected_disp, expected_committed) = reference_symlink_oracle(&sched);
    assert_eq!(cls.disposition, expected_disp);

    let old_owned = old_target.map(ToOwned::to_owned);
    for snap in &fs.crash_snapshots {
        assert!(
            snap == &old_owned || snap.as_deref() == Some(new_target),
            "schedule {seq}: torn or missing destination target {snap:?}"
        );
    }

    let final_dest = fs.entries.get(dest_leaf).map(String::as_str);
    let expected_dest = if expected_committed {
        Some(new_target)
    } else {
        old_target
    };
    assert_eq!(final_dest, expected_dest);

    let cleanup_failed = matches!(
        cls.disposition,
        PublicationDisposition::NotCommitted {
            cleanup: CleanupDisposition::Failed,
            ..
        } | PublicationDisposition::DestinationExists {
            cleanup: CleanupDisposition::Failed,
        }
    );
    if !cleanup_failed {
        assert!(
            fs.leaked_new_stage_leaves().is_empty(),
            "schedule {seq}: leaked staged symlink leaves: {:?}",
            fs.leaked_new_stage_leaves()
        );
    }

    let ack_reached = durability_acknowledgment(&cls, IntermediateDurabilityObservation::Reached);
    let ack_absent = durability_acknowledgment(&cls, IntermediateDurabilityObservation::Absent);
    assert_ne!(
        ack_absent.disposition,
        DurabilityAcknowledgmentDisposition::CommittedDurable
    );
    if cls.disposition == PublicationDisposition::CommittedAndParentSynchronized {
        assert_eq!(
            ack_reached.disposition,
            DurabilityAcknowledgmentDisposition::CommittedDurable
        );
    } else {
        assert_ne!(
            ack_reached.disposition,
            DurabilityAcknowledgmentDisposition::CommittedDurable
        );
    }

    let shell_val = format!("{:?}|{:?}", cls.disposition, final_dest).into_bytes();
    let oracle_val = format!("{expected_disp:?}|{expected_dest:?}").into_bytes();
    verify_symlink_diff_oracle(seq, seed_bytes, case_id, &shell_val, &oracle_val)
}

#[test]
fn wave58_durable_symlink_publication_chaos_256_schedules() -> TestResult {
    let generated_batch = generate_cases(GeneratorProfile {
        seed: 0x5802_57A1_1A4C_C4A0,
        case_count: SYMLINK_SCHEDULE_COUNT,
        maximum_input_bytes: 24,
        shrink_limit: 8,
        schema: tag_id("schema.symlink-chaos.v1")?,
        relation: tag_id("relation.atomic-symlink-swap.v1")?,
    })
    .map_err(err_box)?;
    assert_eq!(
        generated_batch.cases.len(),
        usize::try_from(SYMLINK_SCHEDULE_COUNT)?
    );

    for generated in &generated_batch.cases {
        assert_symlink_schedule_invariants(
            generated.sequence,
            &generated.input,
            generated.identity,
        )?;
    }

    // Negative-deny invalid requests & unsafe stage leaves fail closed before any I/O.
    let bad_req = SymlinkPublicationRequest {
        destination_leaf: "../escape".to_owned(),
        target: String::new(),
        collision_attempt_limit: 0,
        replacement: ReplacementMode::Replace,
        durability: DurabilityMode::DurabilityRequired,
    };
    let mut fs = ChaosSymlinkFs::new(
        "dest",
        None,
        "/mantle/store/a",
        generate_symlink_schedule(&mut DetRng::new(1)),
    );
    let mut names = ChaosStageNames { counter: 0 };
    assert_eq!(
        publish_symlink(&mut fs, &mut names, &bad_req),
        Err(ClassificationError::InvalidRequest(vec![
            RequestIssue::InvalidDestinationLeaf,
            RequestIssue::CollisionLimitZero,
            RequestIssue::InvalidSymlinkTarget,
        ]))
    );
    assert_eq!(
        classify_symlink_publication(
            &SymlinkPublicationRequest {
                destination_leaf: "ok".to_owned(),
                target: "/mantle/store/a".to_owned(),
                collision_attempt_limit: 2,
                replacement: ReplacementMode::Replace,
                durability: DurabilityMode::DurabilityRequired,
            },
            &[PhaseObservation::StageCreated {
                leaf: "ok".to_owned(),
            }],
        ),
        Err(ClassificationError::InvalidStageLeaf)
    );
    assert_eq!(
        classify_symlink_publication(
            &SymlinkPublicationRequest {
                destination_leaf: "ok".to_owned(),
                target: "/mantle/store/a".to_owned(),
                collision_attempt_limit: 2,
                replacement: ReplacementMode::Replace,
                durability: DurabilityMode::DurabilityRequired,
            },
            &[
                PhaseObservation::StageCreated {
                    leaf: ".stage-0".to_owned(),
                },
                PhaseObservation::Failed(OperationPhase::Rename),
            ],
        ),
        Err(ClassificationError::MissingCleanupObservation)
    );
    Ok(())
}

// ============================================================================
// Section 3: Autonomous Ouroboros FSM + Ban-5 TOCTOU + Timeout/Salvage (256 Traces)
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct AutonomousTraceOutcome {
    failure_class: String,
    quarantine_tag: &'static str,
    worker_action: String,
    canary_tag: String,
    ban5_tag: &'static str,
    toctou_tag: &'static str,
    budget_status: &'static str,
    budget_timeout: u64,
    budget_effort: String,
    salvage_decision: String,
    hillclimb_tag: String,
}

fn ref_classify_failure(exit_code: i32, stderr: &str) -> FailureClass {
    let low = stderr.to_ascii_lowercase();
    let timeout_hits = [
        "timed out",
        "timeout",
        "deadline exceeded",
        "deadline_exceeded",
        "lease expired",
    ]
    .iter()
    .any(|m| low.contains(m));
    if exit_code == 124 || timeout_hits {
        return FailureClass::TimeoutExtendable;
    }
    let infra_hits = [
        "connection refused",
        "connection reset",
        "no space left",
        "could not resolve",
        "temporary failure",
        "too many open files",
        "service unavailable",
        "broken pipe",
    ]
    .iter()
    .any(|m| low.contains(m));
    if exit_code == 75 || infra_hits {
        return FailureClass::InfraRetryable;
    }
    let poison_hits = [
        "stack overflow",
        "panicked while panicking",
        "segmentation fault",
        "double free",
    ]
    .iter()
    .any(|m| low.contains(m));
    if exit_code == 134 || exit_code == 139 || poison_hits {
        FailureClass::PoisonPill
    } else {
        FailureClass::CodeSelfHeal
    }
}

fn ref_canary_tag(
    before: &CanarySample,
    after: &CanarySample,
    pol: &CanaryMetricPolicy,
) -> &'static str {
    let min = pol.min_samples.max(1);
    if before.sample_count < min || after.sample_count < min {
        "insufficient"
    } else if after.error_span_count > pol.max_error_spans {
        "rollback_errors"
    } else if before.p95_us > 0
        && u128::from(after.p95_us) * 10_000
            > u128::from(before.p95_us) * u128::from(pol.max_p95_ratio_bps)
    {
        "rollback_p95"
    } else {
        "promote"
    }
}

fn impl_canary_tag(verdict: &CanaryVerdict) -> &'static str {
    match verdict {
        CanaryVerdict::PromoteLeader => "promote",
        CanaryVerdict::InsufficientSamples => "insufficient",
        CanaryVerdict::RollbackMetricRegression(m) if m.starts_with("error spans") => {
            "rollback_errors"
        }
        CanaryVerdict::RollbackMetricRegression(_) => "rollback_p95",
    }
}

fn ref_ban5_admitted(card: &ProofCarryingCard) -> bool {
    card.clippy_warnings == 0
        && card.critic_passed
        && card.tpm2_attested
        && card.test_count_delta >= 0
        && !(card.prod_loc_delta > 0 && card.test_count_delta == 0)
}

fn ref_plan_budget(inp: &AgyTurnBudgetInput) -> Option<AgyTurnBudget> {
    if inp.caller_max_secs < AGY_BUDGET_MIN_SECS || inp.unchecked_tasks == 0 {
        return None;
    }
    let (base, effort) = if inp.unchecked_tasks <= 2 && inp.src_files <= 15 {
        (AGY_BUDGET_SMALL_SECS, AgyEffort::Medium)
    } else if inp.unchecked_tasks <= 5 && inp.src_files <= 40 {
        (AGY_BUDGET_STANDARD_SECS, AgyEffort::Medium)
    } else {
        (AGY_BUDGET_COMPLEX_SECS, AgyEffort::High)
    };
    let ext = base
        .saturating_add(u64::from(inp.prior_timeouts).saturating_mul(AGY_BUDGET_RETRY_STEP_SECS));
    let timeout_secs = ext
        .min(inp.caller_max_secs.min(AGY_BUDGET_MAX_SECS))
        .max(AGY_BUDGET_MIN_SECS);
    Some(AgyTurnBudget {
        timeout_secs,
        effort,
        self_heal_timeout_secs: AGY_SELF_HEAL_BUDGET_SECS.min(timeout_secs),
        self_heal_effort: AgyEffort::Low,
        skip_redundant_workspace_gate: true,
    })
}

fn ref_salvage(exit: i32, stderr: &str, dirty: usize, unchecked: usize) -> AgyTimeoutDecision {
    let low = stderr.to_ascii_lowercase();
    let marker = [
        "print timeout",
        "print_timeout",
        "print-timeout",
        "root agent idle",
        "deadline_exceeded",
    ]
    .iter()
    .any(|m| low.contains(m));
    if matches!(exit, 3 | 124) && marker && dirty > 0 && unchecked == 0 {
        AgyTimeoutDecision::SalvageVerifyDirtyWorktree
    } else {
        AgyTimeoutDecision::FailClosed
    }
}

fn ref_hillclimb_tag(
    obs: &HillclimbAfterObservation,
    pol: &HillclimbAcceptancePolicy,
) -> &'static str {
    let min = pol.canary.min_samples.max(1);
    if obs.after_agy_samples < min {
        "insufficient"
    } else if pol.goal_agy_p95_us == 0 || obs.after_agy_p95_us > pol.goal_agy_p95_us {
        "rejected_goal"
    } else {
        match ref_canary_tag(&obs.before_canary, &obs.after_canary, &pol.canary) {
            "promote" => "accepted",
            "insufficient" => "insufficient",
            _ => "rejected_canary",
        }
    }
}

fn impl_hillclimb_tag(v: &HillclimbGateVerdict) -> &'static str {
    match v {
        HillclimbGateVerdict::Accepted => "accepted",
        HillclimbGateVerdict::RejectedMetricGoal(_) => "rejected_goal",
        HillclimbGateVerdict::RejectedCanary(_) => "rejected_canary",
        HillclimbGateVerdict::InsufficientSamples => "insufficient",
    }
}

fn mutate_card_for_toctou(card: &ProofCarryingCard, kind: usize) -> ProofCarryingCard {
    let mut bad = card.clone();
    match kind % 5 {
        0 => bad.clippy_warnings = bad.clippy_warnings.saturating_add(1),
        1 => bad.critic_passed = false,
        2 => bad.tpm2_attested = false,
        3 => bad.test_count_delta = -1,
        _ => {
            bad.prod_loc_delta = 12;
            bad.test_count_delta = 0;
        }
    }
    bad
}

struct AutonomousTraceInputs<'a> {
    exit_code: i32,
    stderr: &'a str,
    fail_count: u32,
    canary_pol: CanaryMetricPolicy,
    before: CanarySample,
    after: CanarySample,
    card: ProofCarryingCard,
    toctou_card: ProofCarryingCard,
    budget_inp: AgyTurnBudgetInput,
    dirty: usize,
    remaining: usize,
    hc_pol: HillclimbAcceptancePolicy,
    hc_obs: HillclimbAfterObservation,
}

fn eval_autonomous_impl(inp: &AutonomousTraceInputs<'_>) -> AutonomousTraceOutcome {
    let cls = classify_worker_failure(inp.exit_code, inp.stderr);
    let quarantine = should_quarantine(cls, inp.fail_count);
    let action = next_worker_action(cls, inp.fail_count);
    let canary_tag = impl_canary_tag(&evaluate_canary_gate(
        &inp.before,
        &inp.after,
        &inp.canary_pol,
    ));
    let ban5_admitted = can_enter_ban5_queue(&inp.card).is_ok();
    let toctou_mutated_rejected = can_enter_ban5_queue(&inp.toctou_card).is_err();
    assert!(
        toctou_mutated_rejected,
        "TOCTOU mutated card must fail closed"
    );
    let budget = plan_agy_turn_budget(&inp.budget_inp).ok();
    if let Some(ref b) = budget {
        assert!(b.timeout_secs >= AGY_BUDGET_MIN_SECS && b.timeout_secs <= AGY_BUDGET_MAX_SECS);
        assert!(b.timeout_secs <= inp.budget_inp.caller_max_secs);
        assert!(b.self_heal_timeout_secs <= b.timeout_secs);
    }
    let salvage = evaluate_agy_timeout_salvage(inp.exit_code, inp.stderr, inp.dirty, inp.remaining);
    let hc = impl_hillclimb_tag(&evaluate_hillclimb_acceptance(&inp.hc_obs, &inp.hc_pol));
    AutonomousTraceOutcome {
        failure_class: cls.as_str().to_owned(),
        quarantine_tag: if quarantine { "quarantine" } else { "active" },
        worker_action: action.as_str().to_owned(),
        canary_tag: canary_tag.to_owned(),
        ban5_tag: if ban5_admitted { "admitted" } else { "denied" },
        toctou_tag: if toctou_mutated_rejected {
            "rejected"
        } else {
            "bypassed"
        },
        budget_status: if budget.is_some() { "ok" } else { "denied" },
        budget_timeout: budget.as_ref().map_or(0, |b| b.timeout_secs),
        budget_effort: budget
            .as_ref()
            .map_or("none", |b| b.effort.as_str())
            .to_owned(),
        salvage_decision: salvage.as_str().to_owned(),
        hillclimb_tag: hc.to_owned(),
    }
}

fn eval_autonomous_ref(inp: &AutonomousTraceInputs<'_>) -> AutonomousTraceOutcome {
    let cls = ref_classify_failure(inp.exit_code, inp.stderr);
    let quarantine = match cls {
        FailureClass::InfraRetryable | FailureClass::TimeoutExtendable => false,
        FailureClass::CodeSelfHeal => inp.fail_count >= CODE_SELF_HEAL_MAX_ATTEMPTS,
        FailureClass::PoisonPill => inp.fail_count >= 1,
    };
    let action = if quarantine {
        WorkerAction::Quarantine
    } else {
        match cls {
            FailureClass::InfraRetryable => WorkerAction::RetrySameBudget,
            FailureClass::TimeoutExtendable => WorkerAction::RetryExtendedTimeout,
            FailureClass::CodeSelfHeal | FailureClass::PoisonPill => WorkerAction::DispatchSelfHeal,
        }
    };
    let budget = ref_plan_budget(&inp.budget_inp);
    let salvage = ref_salvage(inp.exit_code, inp.stderr, inp.dirty, inp.remaining);
    AutonomousTraceOutcome {
        failure_class: cls.as_str().to_owned(),
        quarantine_tag: if quarantine { "quarantine" } else { "active" },
        worker_action: action.as_str().to_owned(),
        canary_tag: ref_canary_tag(&inp.before, &inp.after, &inp.canary_pol).to_owned(),
        ban5_tag: if ref_ban5_admitted(&inp.card) {
            "admitted"
        } else {
            "denied"
        },
        toctou_tag: if ref_ban5_admitted(&inp.toctou_card) {
            "bypassed"
        } else {
            "rejected"
        },
        budget_status: if budget.is_some() { "ok" } else { "denied" },
        budget_timeout: budget.as_ref().map_or(0, |b| b.timeout_secs),
        budget_effort: budget
            .as_ref()
            .map_or("none", |b| b.effort.as_str())
            .to_owned(),
        salvage_decision: salvage.as_str().to_owned(),
        hillclimb_tag: ref_hillclimb_tag(&inp.hc_obs, &inp.hc_pol).to_owned(),
    }
}

fn build_autonomous_trace_inputs(seq: u32, rng: &mut DetRng) -> AutonomousTraceInputs<'static> {
    const EXITS: [i32; 8] = [0, 1, 3, 75, 101, 124, 134, 139];
    const STDERRS: [&str; 9] = [
        "",
        "error[E0308]: mismatched types",
        "Connection refused",
        "cargo test TIMED OUT",
        "fatal runtime error: stack overflow",
        "root agent idle; print timeout after 7m",
        "AGY_ERROR: DEADLINE_EXCEEDED",
        "broken pipe while streaming",
        "double free detected",
    ];
    let canary_pol = CanaryMetricPolicy {
        min_samples: rng.next_u64() % 5,
        max_error_spans: rng.next_u64() % 3,
        max_p95_ratio_bps: 8_000 + (rng.next_u64() % 10_000),
    };
    let before = CanarySample {
        sample_count: rng.next_u64() % 8,
        p95_us: if rng.chance(15) {
            0
        } else {
            500 + (rng.next_u64() % 4_000)
        },
        error_span_count: 0,
    };
    let after = CanarySample {
        sample_count: rng.next_u64() % 8,
        p95_us: 500 + (rng.next_u64() % 8_000),
        error_span_count: rng.next_u64() % 4,
    };
    let card = ProofCarryingCard {
        prod_loc_delta: i64::try_from(rng.range_usize(40)).unwrap_or(0) - 10,
        test_count_delta: i64::try_from(rng.range_usize(6)).unwrap_or(0) - 1,
        clippy_warnings: u32::try_from(usize::from(rng.chance(25))).unwrap_or(0),
        critic_passed: rng.chance(75),
        tpm2_attested: rng.chance(75),
    };
    let toctou_card = mutate_card_for_toctou(&card, usize::try_from(seq).unwrap_or(0));
    AutonomousTraceInputs {
        exit_code: rng.pick(&EXITS).copied().unwrap_or(1),
        stderr: rng.pick(&STDERRS).copied().unwrap_or(""),
        fail_count: u32::try_from(rng.range_usize(6)).unwrap_or(0),
        canary_pol: canary_pol.clone(),
        before: before.clone(),
        after: after.clone(),
        card,
        toctou_card,
        budget_inp: AgyTurnBudgetInput {
            unchecked_tasks: u32::try_from(rng.range_usize(9)).unwrap_or(0),
            src_files: u32::try_from(rng.range_usize(70)).unwrap_or(0),
            prior_timeouts: u32::try_from(rng.range_usize(6)).unwrap_or(0),
            caller_max_secs: match rng.range_usize(5) {
                0 => 0,
                1 => 90,
                2 => 200,
                3 => 440,
                _ => 1_800,
            },
        },
        dirty: rng.range_usize(4),
        remaining: rng.range_usize(3),
        hc_pol: HillclimbAcceptancePolicy {
            goal_agy_p95_us: if rng.chance(12) { 0 } else { 450_971_500 },
            canary: canary_pol,
        },
        hc_obs: HillclimbAfterObservation {
            after_agy_samples: rng.next_u64() % 8,
            after_agy_p95_us: 300_000_000 + (rng.next_u64() % 300_000_000),
            before_canary: before,
            after_canary: after,
        },
    }
}

fn run_autonomous_fsm_trace(
    seq: u32,
    seed_bytes: &[u8],
    case_id: Identity,
) -> Result<(), Box<dyn Error>> {
    let mut rng = DetRng::from_bytes(seed_bytes);
    let inp = build_autonomous_trace_inputs(seq, &mut rng);
    let impl_out = eval_autonomous_impl(&inp);
    let ref_out = eval_autonomous_ref(&inp);
    assert_eq!(impl_out, ref_out, "trace {seq} diverged");

    let impl_bytes = serde_json::to_vec(&impl_out).map_err(err_box)?;
    let ref_bytes = serde_json::to_vec(&ref_out).map_err(err_box)?;
    let case = admit_wave58_case("prog.autonomous-fsm-matrix.v1", seed_bytes, "init.fsm.v1")?;
    let left = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_FSM_IMPL,
        adapter: ADAPTER_FSM_IMPL,
        schema: "schema.autonomous-fsm-trace.v1",
        value_bytes: impl_bytes.clone(),
        events: vec![make_event("ouroboros.fsm", "evaluate", &impl_bytes)?],
        final_state_bytes: &impl_bytes,
        metadata: &["ouroboros", "ban5-toctou"],
    })?;
    let right = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_FSM_ORACLE,
        adapter: ADAPTER_FSM_ORACLE,
        schema: "schema.autonomous-fsm-trace.v1",
        value_bytes: ref_bytes.clone(),
        events: vec![make_event("ouroboros.fsm", "evaluate", &ref_bytes)?],
        final_state_bytes: &ref_bytes,
        metadata: &["ban5-toctou", "ouroboros"],
    })?;
    let trace_id = derive_id(b"kiln2.w58.fsm-trace.v1", &[&seq.to_le_bytes()])?;
    let _artifact = verify_pair_and_replay(&case, &left, &right, case_id, trace_id)?;
    Ok(())
}

#[test]
fn wave58_autonomous_fsm_ban5_toctou_and_salvage_differential_256_traces() -> TestResult {
    let generated_batch = generate_cases(GeneratorProfile {
        seed: 0x5803_0000_BA45_F5A1,
        case_count: AUTONOMOUS_TRACE_COUNT,
        maximum_input_bytes: 32,
        shrink_limit: 8,
        schema: tag_id("schema.autonomous-fsm-traces.v1")?,
        relation: tag_id("relation.fail-closed-invariants.v1")?,
    })
    .map_err(err_box)?;
    assert_eq!(
        generated_batch.cases.len(),
        usize::try_from(AUTONOMOUS_TRACE_COUNT)?
    );

    for generated in &generated_batch.cases {
        run_autonomous_fsm_trace(generated.sequence, &generated.input, generated.identity)?;
    }

    // Explicit overflow boundary check at u64::MAX on canary p95 ratio.
    let extreme_pol = CanaryMetricPolicy {
        min_samples: 0, // Must clamp to >= 1
        max_error_spans: 0,
        max_p95_ratio_bps: u64::MAX,
    };
    assert_eq!(
        evaluate_canary_gate(
            &CanarySample {
                sample_count: 0,
                p95_us: 100,
                error_span_count: 0
            },
            &CanarySample {
                sample_count: 1,
                p95_us: 100,
                error_span_count: 0
            },
            &extreme_pol,
        ),
        CanaryVerdict::InsufficientSamples
    );
    assert_eq!(
        evaluate_canary_gate(
            &CanarySample {
                sample_count: 1,
                p95_us: u64::MAX,
                error_span_count: 0
            },
            &CanarySample {
                sample_count: 1,
                p95_us: u64::MAX,
                error_span_count: 0
            },
            &extreme_pol,
        ),
        CanaryVerdict::PromoteLeader
    );
    Ok(())
}

// ============================================================================
// Section 4: Radicle COB Read-Only Ingress & Secret-Screen Adversarial Chaos (240 Cases)
// ============================================================================

const CLEAN_RID: &str = "rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5";
const CLEAN_OID: &str = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d";
const CLEAN_REV: &str = "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e";
const CLEAN_HEAD: &str = "abcdef0123456789abcdef0123456789abcdef01";
const CLEAN_DID: &str = "did:key:z6MksFqXN3Yhqk8pTJdUGLwATkRfQvwZXPqR2qMEhbS9wGTT";

fn dynamic_secret_token(variant: usize) -> String {
    match variant % 3 {
        0 => format!("{}{}", "ghp_", "Zy98Xw76Vu54".repeat(3)),
        1 => format!(
            "{}{}",
            "github_pat_", "11AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSs"
        ),
        _ => format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
    }
}

fn clean_cob_event() -> RadicleCobEvent {
    RadicleCobEvent {
        rid: CLEAN_RID.to_owned(),
        cob_type: "xyz.radicle.review".to_owned(),
        object_id: CLEAN_OID.to_owned(),
        head_oid: CLEAN_HEAD.to_owned(),
        action: "comment".to_owned(),
        summary: "clean read only cob ingress".to_owned(),
        body: Some("all checks passed".to_owned()),
        author_did: CLEAN_DID.to_owned(),
    }
}

fn clean_cob_record() -> CobRecord {
    let payload_json = r#"{"verdict":"admitted","wave":58}"#.to_owned();
    let payload_digest = VcsDigest::of_bytes(payload_json.as_bytes());
    CobRecord {
        repo: "OnixResearch/kiln2".to_owned(),
        cob_type: "xyz.radicle.review".to_owned(),
        object_id: CLEAN_OID.to_owned(),
        epoch: 1,
        actor_id: "onix-agent".to_owned(),
        payload_digest,
        payload_json,
        updated_log_index: 1,
        updated_term: 1,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RadicleRejectClass {
    InvalidField,
    SecretScreen,
    ControlChars,
    PayloadTooLarge,
    InvalidJson,
    VcsRejected,
}

fn classify_radicle_err(err: &RadicleForgeError) -> RadicleRejectClass {
    match err {
        RadicleForgeError::InvalidField { .. }
        | RadicleForgeError::OperatorAuthorityRequired
        | RadicleForgeError::EmptyOperatorAttestation
        | RadicleForgeError::ReplayRejected { .. }
        | RadicleForgeError::DigestEncoding => RadicleRejectClass::InvalidField,
        RadicleForgeError::SecretScreenViolation { .. } => RadicleRejectClass::SecretScreen,
        RadicleForgeError::ControlCharactersInPayload => RadicleRejectClass::ControlChars,
        RadicleForgeError::PayloadTooLarge { .. } => RadicleRejectClass::PayloadTooLarge,
        RadicleForgeError::InvalidJsonPayload { .. } => RadicleRejectClass::InvalidJson,
        RadicleForgeError::VcsModel(_) | RadicleForgeError::VcsState(_) => {
            RadicleRejectClass::VcsRejected
        }
    }
}

fn exec_radicle_mutation_low(
    kind: usize,
    seq: u32,
    rng: &mut DetRng,
) -> Result<(RadicleRejectClass, RadicleRejectClass), Box<dyn Error>> {
    match kind {
        0 => {
            let bad_rids = [
                "git:z3gqcJUoA1n9HaHKufZs5FCSGgv5".to_owned(),
                "rad:z000000000".to_owned(),
                "rad:zOIl12345678".to_owned(),
                "rad:zshort".to_owned(),
                format!("rad:z{}", "a".repeat(130)),
            ];
            let mut cob = clean_cob_event();
            cob.rid = rng
                .pick(&bad_rids)
                .cloned()
                .unwrap_or_else(|| "bad".to_owned());
            let raw = serde_json::to_vec(&RadicleEventPayload::Cob(cob)).map_err(err_box)?;
            let err = translate_radicle_json(&raw)
                .err()
                .ok_or_else(|| err_msg("malformed RID must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::InvalidField))
        }
        1 => {
            let bad_types = [
                "nodot".to_owned(),
                ".leading.dot".to_owned(),
                "trailing.dot.".to_owned(),
                "xyz.radicle/slash".to_owned(),
                "xyz.radicle:colon".to_owned(),
                format!("xyz.{}", "a".repeat(130)),
            ];
            let mut cob = clean_cob_event();
            cob.cob_type = rng
                .pick(&bad_types)
                .cloned()
                .unwrap_or_else(|| "bad".to_owned());
            let raw = serde_json::to_vec(&RadicleEventPayload::Cob(cob)).map_err(err_box)?;
            let err = translate_radicle_json(&raw)
                .err()
                .ok_or_else(|| err_msg("invalid COB type must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::InvalidField))
        }
        2 => {
            let secret = dynamic_secret_token(usize::try_from(seq).unwrap_or(0));
            let mut cob = clean_cob_event();
            if rng.chance(50) {
                cob.summary = format!("debug token={secret}");
            } else {
                cob.body = Some(format!("leaked {secret}"));
            }
            let raw = serde_json::to_vec(&RadicleEventPayload::Cob(cob)).map_err(err_box)?;
            let err = translate_radicle_json(&raw)
                .err()
                .ok_or_else(|| err_msg("secret in COB must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::SecretScreen))
        }
        3 => {
            let secret = dynamic_secret_token(usize::try_from(seq).unwrap_or(0));
            let patch = RadiclePatchEvent {
                rid: CLEAN_RID.to_owned(),
                patch_id: CLEAN_OID.to_owned(),
                revision_id: CLEAN_REV.to_owned(),
                head_oid: CLEAN_HEAD.to_owned(),
                action: "opened".to_owned(),
                title: "clean title".to_owned(),
                description: None,
                author_did: CLEAN_DID.to_owned(),
                labels: vec![format!("label:{secret}")],
            };
            let raw = serde_json::to_vec(&RadicleEventPayload::Patch(patch)).map_err(err_box)?;
            let err = translate_radicle_json(&raw)
                .err()
                .ok_or_else(|| err_msg("secret in Patch label must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::SecretScreen))
        }
        _ => {
            let mut raw = serde_json::to_vec(&RadicleEventPayload::Cob(clean_cob_event()))
                .map_err(err_box)?;
            let ctrl = match rng.range_usize(4) {
                0 => 0x00_u8,
                1 => 0x07_u8,
                2 => 0x1B_u8,
                _ => 0x7F_u8,
            };
            raw.push(ctrl);
            let err = translate_radicle_json(&raw)
                .err()
                .ok_or_else(|| err_msg("control bytes must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::ControlChars))
        }
    }
}

fn exec_radicle_mutation_high(
    kind: usize,
    seq: u32,
    rng: &mut DetRng,
) -> Result<(RadicleRejectClass, RadicleRejectClass), Box<dyn Error>> {
    match kind {
        5 => {
            if seq == 5 {
                let raw = vec![b' '; MAX_RADICLE_PAYLOAD_BYTES.saturating_add(1)];
                let err = translate_radicle_json(&raw)
                    .err()
                    .ok_or_else(|| err_msg("oversized raw JSON must fail closed"))?;
                Ok((
                    classify_radicle_err(&err),
                    RadicleRejectClass::PayloadTooLarge,
                ))
            } else if seq == 15 || seq == 25 {
                let big = format!(
                    "\"{}\"",
                    "x".repeat(MAX_COB_PAYLOAD_BYTES.saturating_add(1))
                );
                let mut rec = clean_cob_record();
                rec.payload_digest = VcsDigest::of_bytes(big.as_bytes());
                rec.payload_json = big;
                let err = validate_radicle_cob_record(CLEAN_RID, &rec)
                    .err()
                    .ok_or_else(|| err_msg("oversized COB record must fail closed"))?;
                assert!(matches!(
                    err,
                    RadicleForgeError::VcsState(VcsStateError::Model(
                        VcsModelError::PayloadTooLarge { .. }
                    ))
                ));
                Ok((classify_radicle_err(&err), RadicleRejectClass::VcsRejected))
            } else {
                let bad_json = format!("{{not-json-{seq}");
                let mut rec = clean_cob_record();
                rec.payload_digest = VcsDigest::of_bytes(bad_json.as_bytes());
                rec.payload_json = bad_json;
                let err = validate_radicle_cob_record(CLEAN_RID, &rec)
                    .err()
                    .ok_or_else(|| err_msg("malformed COB JSON must fail closed"))?;
                assert!(matches!(
                    err,
                    RadicleForgeError::VcsState(VcsStateError::Model(
                        VcsModelError::Serialization { .. }
                    ))
                ));
                Ok((classify_radicle_err(&err), RadicleRejectClass::VcsRejected))
            }
        }
        6 => {
            let raw = br#"{"kind":"cob","rid":"rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5","cob_type":"xyz.radicle.review","object_id":"1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d","head_oid":"abcdef0123456789abcdef0123456789abcdef01","action":"comment","summary":"ok","author_did":"did:key:z6MksFqXN3Yhqk8pTJdUGLwATkRfQvwZXPqR2qMEhbS9wGTT","smuggled":true}"#;
            let err = translate_radicle_json(raw)
                .err()
                .ok_or_else(|| err_msg("unknown JSON field must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::InvalidJson))
        }
        7 => {
            let mut rec = clean_cob_record();
            rec.payload_digest = VcsDigest::of_bytes(b"tampered-digest");
            let err = validate_radicle_cob_record(CLEAN_RID, &rec)
                .err()
                .ok_or_else(|| err_msg("tampered COB digest must fail closed"))?;
            assert!(matches!(
                err,
                RadicleForgeError::VcsState(VcsStateError::CobPayloadDigestMismatch { .. })
            ));
            Ok((classify_radicle_err(&err), RadicleRejectClass::VcsRejected))
        }
        8 => {
            let secret = dynamic_secret_token(usize::try_from(seq).unwrap_or(0));
            let body = format!(r#"{{"token":"{secret}"}}"#);
            let mut rec = clean_cob_record();
            rec.payload_digest = VcsDigest::of_bytes(body.as_bytes());
            rec.payload_json = body;
            let err = validate_radicle_cob_record(CLEAN_RID, &rec)
                .err()
                .ok_or_else(|| err_msg("secret in CobRecord must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::SecretScreen))
        }
        _ => {
            let mut cob = clean_cob_event();
            if rng.chance(50) {
                "ABCDEF0123456789abcdef0123456789abcdef01".clone_into(&mut cob.head_oid);
            } else {
                "did:web:evil.example".clone_into(&mut cob.author_did);
            }
            let raw = serde_json::to_vec(&RadicleEventPayload::Cob(cob)).map_err(err_box)?;
            let err = translate_radicle_json(&raw)
                .err()
                .ok_or_else(|| err_msg("invalid OID/DID must fail closed"))?;
            Ok((classify_radicle_err(&err), RadicleRejectClass::InvalidField))
        }
    }
}

fn run_radicle_adversarial_case(
    seq: u32,
    seed_bytes: &[u8],
    case_id: Identity,
) -> Result<(), Box<dyn Error>> {
    let mut rng = DetRng::from_bytes(seed_bytes);
    let kind = usize::try_from(seq).unwrap_or(0) % 10;
    let (got_class, expected_class) = if kind < 5 {
        exec_radicle_mutation_low(kind, seq, &mut rng)?
    } else {
        exec_radicle_mutation_high(kind, seq, &mut rng)?
    };
    assert_eq!(got_class, expected_class, "radicle case {seq} kind {kind}");

    let impl_bytes = format!("{got_class:?}").into_bytes();
    let ref_bytes = format!("{expected_class:?}").into_bytes();
    let case = admit_wave58_case("prog.radicle-adversarial.v1", seed_bytes, "init.rad.v1")?;
    let left = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_RADICLE_IMPL,
        adapter: ADAPTER_RADICLE_IMPL,
        schema: "schema.radicle-reject-class.v1",
        value_bytes: impl_bytes.clone(),
        events: vec![make_event("forge.radicle", "ingress-reject", &impl_bytes)?],
        final_state_bytes: &impl_bytes,
        metadata: &["read-only", "fail-closed"],
    })?;
    let right = build_observation(ObsSpec {
        case: &case,
        backend: BACKEND_RADICLE_ORACLE,
        adapter: ADAPTER_RADICLE_ORACLE,
        schema: "schema.radicle-reject-class.v1",
        value_bytes: ref_bytes.clone(),
        events: vec![make_event("forge.radicle", "ingress-reject", &ref_bytes)?],
        final_state_bytes: &ref_bytes,
        metadata: &["fail-closed", "read-only"],
    })?;
    let adv_id = derive_id(b"kiln2.w58.rad-adv.v1", &[&seq.to_le_bytes()])?;
    let _artifact = verify_pair_and_replay(&case, &left, &right, case_id, adv_id)?;
    Ok(())
}

#[test]
fn wave58_radicle_cob_ingress_and_secret_screen_adversarial_240_cases() -> TestResult {
    let generated_batch = generate_cases(GeneratorProfile {
        seed: 0x5804_BAD1_C1EC_0B00,
        case_count: RADICLE_ADVERSARIAL_COUNT,
        maximum_input_bytes: 24,
        shrink_limit: 8,
        schema: tag_id("schema.radicle-adversarial.v1")?,
        relation: tag_id("relation.radicle-readonly-fail-closed.v1")?,
    })
    .map_err(err_box)?;
    assert_eq!(
        generated_batch.cases.len(),
        usize::try_from(RADICLE_ADVERSARIAL_COUNT)?
    );

    for generated in &generated_batch.cases {
        run_radicle_adversarial_case(generated.sequence, &generated.input, generated.identity)?;
    }

    // Positive read-only idempotence & zero-mutation verification.
    let raw_cob =
        serde_json::to_vec(&RadicleEventPayload::Cob(clean_cob_event())).map_err(err_box)?;
    let ev1 = translate_radicle_json(&raw_cob).map_err(err_box)?;
    let ev2 = translate_radicle_json(&raw_cob).map_err(err_box)?;
    assert_eq!(ev1, ev2);
    assert_eq!(ev1.kind, RadicleEventKind::Cob);
    let verdict = check_metamorphic_relation(
        tag_id("radicle.clean.run1")?,
        tag_id("radicle.clean.run2")?,
        Identity::from_bytes(*ev1.event_receipt.as_bytes()),
        Identity::from_bytes(*ev2.event_receipt.as_bytes()),
    );
    assert_eq!(verdict, MetamorphicVerdict::Preserved);

    let valid_cob = clean_cob_record();
    let digest = validate_radicle_cob_record(CLEAN_RID, &valid_cob).map_err(err_box)?;
    assert_eq!(digest, valid_cob.payload_digest);

    // Zero mutation side effects: operator guard refuses publication without explicit authority.
    let denied = authorize_publication(
        &PublicationAuthorization {
            explicit_operator_authority: false,
            operator_attestation: "operator-signed".to_owned(),
            operator_id: Some("op-1".to_owned()),
        },
        &RadicleMutationCommand::SyncSeedNode {
            rid: CLEAN_RID.to_owned(),
        },
    );
    assert_eq!(denied, Err(RadicleForgeError::OperatorAuthorityRequired));
    let empty_att = authorize_publication(
        &PublicationAuthorization {
            explicit_operator_authority: true,
            operator_attestation: "   ".to_owned(),
            operator_id: Some("op-1".to_owned()),
        },
        &RadicleMutationCommand::SyncSeedNode {
            rid: CLEAN_RID.to_owned(),
        },
    );
    assert_eq!(empty_att, Err(RadicleForgeError::EmptyOperatorAttestation));
    Ok(())
}
