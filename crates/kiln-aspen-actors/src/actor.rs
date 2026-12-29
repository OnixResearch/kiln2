//! Pure `#![no_std]` Aspen Dataspace actor compiling `kiln-domain` SDLC state machines.
//!
//! Wraps [`ClaimRegistry`], [`HostDrainState`], and [`MergeGateVerdict`] inside an authoritative
//! [`SdlcDataspaceActor`] backed by Aspen's [`RuntimeState`]. Every state transition commits
//! canonical packed Preserves ([`PackedValue`]) assertions and computes deterministic
//! [`molten_dataspace_core`] assertion references and [`Blake3Hex64`] state digests.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use kiln_domain::{
    Blake3Hex64, ClaimError, ClaimId, ClaimLease, ClaimRegistry, ClaimRequest, ClaimScope,
    ClaimTransferOutcome, DrainError, DrainOutcome, DrainStage, DrainStageStatus, HostDrainPlan,
    HostDrainRequest, HostDrainState, MergeGateVerdict, MergeTrainError, MergeTrainInput,
    encode_claim_preserves, evaluate_merge_gate,
};
use molten_dataspace_core::dataspace::RuntimeState;
use molten_dataspace_core::datum::RuntimeValue;
use molten_dataspace_core::denial::DataspaceError;
use molten_dataspace_core::journal::{RuntimeAssertion, RuntimeStep, RuntimeTurnCause};
use molten_preserves_core::build::{bool_value, record, sequence, string, u64_value};
use molten_preserves_core::model::PackedValue;
use molten_preserves_core::writer::encode_canonical;
use molten_raft_core::model::RaftEngineProfile;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::partitions::{
    PartitionError, PartitionTransportFrame, SdlcPartition, SdlcPartitionRouter,
    encode_partition_transport_frame, validate_partition_transport_frame,
};

/// Canonical command vocabulary accepted by [`SdlcDataspaceActor::apply`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SdlcCommand {
    AcquireClaim(ClaimRequest),
    RecordTouched {
        claim_id: ClaimId,
        expected_fence: u64,
        units: BTreeSet<ClaimScope>,
    },
    RenewClaim {
        claim_id: ClaimId,
        expected_fence: u64,
        extend_ms: u64,
        now_ms: u64,
    },
    TransferClaimHost {
        claim_id: ClaimId,
        expected_fence: u64,
        destination_host: String,
    },
    ReleaseClaim {
        claim_id: ClaimId,
        expected_fence: u64,
    },
    StartDrain(HostDrainRequest),
    ObserveDrainStage {
        host: String,
        stage: DrainStage,
        status: DrainStageStatus,
    },
    TransferDrainClaims {
        host: String,
    },
    VerifyDrainEvacuation {
        host: String,
    },
    RecordMergeVerdict(MergeGateVerdict),
}

impl SdlcCommand {
    /// Deterministic Multi-Raft [`SdlcPartition`] owning this command.
    pub const fn partition(&self) -> SdlcPartition {
        match self {
            Self::AcquireClaim(_)
            | Self::RecordTouched { .. }
            | Self::RenewClaim { .. }
            | Self::TransferClaimHost { .. }
            | Self::ReleaseClaim { .. } => SdlcPartition::Claims,
            Self::StartDrain(_)
            | Self::ObserveDrainStage { .. }
            | Self::TransferDrainClaims { .. }
            | Self::VerifyDrainEvacuation { .. } => SdlcPartition::HostDrains,
            Self::RecordMergeVerdict(_) => SdlcPartition::MergeTrain,
        }
    }

    const fn cause_label(&self) -> &'static str {
        match self {
            Self::AcquireClaim(_) => "sdlc.claim.acquire",
            Self::RecordTouched { .. } => "sdlc.claim.record-touched",
            Self::RenewClaim { .. } => "sdlc.claim.renew",
            Self::TransferClaimHost { .. } => "sdlc.claim.transfer-host",
            Self::ReleaseClaim { .. } => "sdlc.claim.release",
            Self::StartDrain(_) => "sdlc.drain.start",
            Self::ObserveDrainStage { .. } => "sdlc.drain.observe-stage",
            Self::TransferDrainClaims { .. } => "sdlc.drain.transfer-claims",
            Self::VerifyDrainEvacuation { .. } => "sdlc.drain.verify-evacuation",
            Self::RecordMergeVerdict(_) => "sdlc.merge.record-verdict",
        }
    }
}

/// Typed transition outcome returned inside [`SdlcTransitionReceipt`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SdlcTransitionOutcome {
    ClaimAcquired(ClaimLease),
    ClaimTouched(ClaimLease),
    ClaimRenewed(ClaimLease),
    ClaimTransferred(ClaimTransferOutcome),
    ClaimReleased(ClaimLease),
    DrainStarted(HostDrainPlan),
    DrainStageObserved {
        host: String,
        stage: DrainStage,
        status: DrainStageStatus,
        outcome: DrainOutcome,
    },
    DrainClaimsTransferred {
        host: String,
        destination_host: String,
        transferred_count: usize,
    },
    DrainEvacuationVerified {
        host: String,
        ready_for_maintenance: bool,
    },
    MergeVerdictRecorded(MergeGateVerdict),
}

/// Authoritative transition receipt carrying the emitted Aspen [`PackedValue`] assertion,
/// `molten_dataspace_core` assertion/value refs, and resulting [`Blake3Hex64`] state digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcTransitionReceipt {
    pub partition: SdlcPartition,
    pub sequence: u64,
    pub emitted_assertion: PackedValue,
    pub assertion_ref: String,
    pub value_ref: String,
    pub assertion_digest: Blake3Hex64,
    pub state_digest: Blake3Hex64,
    pub live_assertion_count: usize,
    pub outcome: SdlcTransitionOutcome,
}

/// Read-only projection DTO emitted by [`SdlcDataspaceActor::snapshot`] for `kiln-projections`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdlcDataspaceSnapshot {
    pub cluster_id: String,
    pub actor_id: String,
    pub sequence: u64,
    pub current_fence: u64,
    pub active_claims: Vec<ClaimLease>,
    pub host_drains: BTreeMap<String, HostDrainState>,
    pub merge_verdicts: BTreeMap<String, MergeGateVerdict>,
    pub dataspace_snapshot_ref: String,
    pub state_digest: Blake3Hex64,
    pub assertion_count: usize,
}

/// Typed fail-closed error emitted by [`SdlcDataspaceActor`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ActorError {
    #[error("actor_id must not be empty")]
    EmptyActorId,
    #[error("host drain not found for host `{0}`")]
    DrainNotFound(String),
    #[error("host `{0}` already has an active or halted drain")]
    DrainAlreadyActive(String),
    #[error("merge verdict change_id must not be empty")]
    EmptyMergeVerdictChangeId,
    #[error("claim FSM error: {0}")]
    Claim(#[from] ClaimError),
    #[error("host drain FSM error: {0}")]
    Drain(#[from] DrainError),
    #[error("merge-train gate error: {0}")]
    MergeTrain(#[from] MergeTrainError),
    #[error("Aspen dataspace kernel error: {0}")]
    Dataspace(#[from] DataspaceError),
    #[error("Multi-Raft partition error: {0}")]
    Partition(#[from] PartitionError),
}

fn encode_scopes(scopes: &BTreeSet<ClaimScope>) -> PackedValue {
    sequence(
        scopes
            .iter()
            .map(|s| record("claim-scope", vec![string(&s.target), string(&s.unit)]))
            .collect(),
    )
}

/// Encode a live [`ClaimLease`] into a canonical Aspen [`PackedValue`] dataspace assertion.
pub fn encode_claim_assertion(lease: &ClaimLease) -> PackedValue {
    let (_, domain_id) = encode_claim_preserves(lease);
    record(
        "kiln2.aspen.claim-lease.v1",
        vec![
            string(&lease.id.0),
            string(&lease.holder.session_id),
            string(&lease.holder.host),
            encode_scopes(&lease.scopes),
            encode_scopes(&lease.touched_units),
            string(&lease.purpose),
            u64_value(lease.fence),
            u64_value(u64::from(lease.renewals)),
            u64_value(lease.created_at_ms),
            u64_value(lease.expires_at_ms),
            string(domain_id.digest.to_wire()),
        ],
    )
}

/// Encode a released [`ClaimLease`] transition marker into a canonical Aspen [`PackedValue`].
pub fn encode_claim_released_assertion(lease: &ClaimLease) -> PackedValue {
    record(
        "kiln2.aspen.claim-released.v1",
        vec![
            string(&lease.id.0),
            string(&lease.holder.session_id),
            string(&lease.holder.host),
            u64_value(lease.fence),
        ],
    )
}

/// Encode a [`HostDrainState`] into a canonical Aspen [`PackedValue`] dataspace assertion.
pub fn encode_drain_assertion(drain: &HostDrainState) -> PackedValue {
    let stages = drain
        .plan
        .stages
        .iter()
        .map(|s| string(drain_stage_label(*s)))
        .collect();
    let statuses = drain
        .stage_status
        .iter()
        .map(|(s, st)| {
            record(
                "drain-stage-status",
                vec![
                    string(drain_stage_label(*s)),
                    string(drain_stage_status_label(*st)),
                ],
            )
        })
        .collect();
    record(
        "kiln2.aspen.host-drain.v1",
        vec![
            string(drain.plan.plan_id.to_wire()),
            string(&drain.plan.host),
            string(&drain.plan.destination_host),
            string(drain_outcome_label(drain.outcome)),
            u64_value(drain.plan.created_at_ms),
            sequence(stages),
            sequence(statuses),
            sequence(drain.plan.movable_guest_ids.iter().map(string).collect()),
            sequence(drain.plan.pinned_workload_ids.iter().map(string).collect()),
        ],
    )
}

/// Encode a [`MergeGateVerdict`] into a canonical Aspen [`PackedValue`] dataspace assertion
/// matching `kiln_domain::encode_merge_verdict_preserves`.
pub fn encode_merge_verdict_assertion(verdict: &MergeGateVerdict) -> PackedValue {
    let reasons: Vec<PackedValue> = verdict.reasons.iter().map(string).collect();
    record(
        "kiln2.merge-verdict.v1",
        vec![
            string(&verdict.change_id),
            bool_value(verdict.admitted),
            string(verdict.gate_digest.to_wire()),
            sequence(reasons),
        ],
    )
}

const fn drain_stage_label(stage: DrainStage) -> &'static str {
    match stage {
        DrainStage::CordonHost => "cordon_host",
        DrainStage::TransferRaftLeaders => "transfer_raft_leaders",
        DrainStage::EvacuateGuests => "evacuate_guests",
        DrainStage::TransferAgentClaims => "transfer_agent_claims",
        DrainStage::StopPinnedWorkloads => "stop_pinned_workloads",
        DrainStage::VerifyEvacuation => "verify_evacuation",
    }
}

const fn drain_stage_status_label(status: DrainStageStatus) -> &'static str {
    match status {
        DrainStageStatus::Pending => "pending",
        DrainStageStatus::InProgress => "in_progress",
        DrainStageStatus::Completed => "completed",
        DrainStageStatus::Uncertain => "uncertain",
        DrainStageStatus::Failed => "failed",
    }
}

const fn drain_outcome_label(outcome: DrainOutcome) -> &'static str {
    match outcome {
        DrainOutcome::InProgress => "in_progress",
        DrainOutcome::EvacuatedReadyForMaintenance => "evacuated_ready_for_maintenance",
        DrainOutcome::HaltedUncertain => "halted_uncertain",
        DrainOutcome::Failed => "failed",
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum AssertionKey {
    Claim(ClaimId),
    Drain(String),
    Verdict(String),
}

impl AssertionKey {
    const fn partition(&self) -> SdlcPartition {
        match self {
            Self::Claim(_) => SdlcPartition::Claims,
            Self::Drain(_) => SdlcPartition::HostDrains,
            Self::Verdict(_) => SdlcPartition::MergeTrain,
        }
    }
}

/// Pure `#![no_std]` Aspen Multi-Raft Dataspace actor hosting `kiln-domain` SDLC state machines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcDataspaceActor {
    actor_id: String,
    partitions: SdlcPartitionRouter,
    dataspace: RuntimeState,
    claims: ClaimRegistry,
    drains: BTreeMap<String, HostDrainState>,
    merge_verdicts: BTreeMap<String, MergeGateVerdict>,
    assertions: BTreeMap<AssertionKey, RuntimeValue>,
    sequence: u64,
}

impl SdlcDataspaceActor {
    /// Construct a fresh [`SdlcDataspaceActor`] bound to `cluster_id` using Aspen's dynamic
    /// Multi-Raft profile at generation `1`.
    pub fn new(cluster_id: &str, actor_id: &str, seed: u64) -> Result<Self, ActorError> {
        let partitions = SdlcPartitionRouter::new(cluster_id, RaftEngineProfile::Dynamic, 1)?;
        Self::with_partition_router(actor_id, seed, partitions)
    }

    /// Construct a fresh [`SdlcDataspaceActor`] with a pre-configured [`SdlcPartitionRouter`].
    pub fn with_partition_router(
        actor_id: &str,
        seed: u64,
        partitions: SdlcPartitionRouter,
    ) -> Result<Self, ActorError> {
        let trimmed = actor_id.trim();
        if trimmed.is_empty() {
            return Err(ActorError::EmptyActorId);
        }
        Ok(Self {
            actor_id: trimmed.to_string(),
            partitions,
            dataspace: RuntimeState::new(seed),
            claims: ClaimRegistry::new(),
            drains: BTreeMap::new(),
            merge_verdicts: BTreeMap::new(),
            assertions: BTreeMap::new(),
            sequence: 0,
        })
    }

    /// Execute one authoritative [`SdlcCommand`], committing canonical Preserves assertions into
    /// Aspen's [`RuntimeState`] and returning a deterministic [`SdlcTransitionReceipt`].
    pub fn apply(&mut self, command: SdlcCommand) -> Result<SdlcTransitionReceipt, ActorError> {
        let cause = command.cause_label();
        match command.partition() {
            SdlcPartition::Claims => self.apply_claim_command(cause, command),
            SdlcPartition::HostDrains => self.apply_drain_command(cause, command),
            SdlcPartition::MergeTrain | SdlcPartition::CairnChanges => {
                self.apply_verdict_command(cause, command)
            }
        }
    }

    /// Evaluate a [`MergeTrainInput`] through `kiln_domain::evaluate_merge_gate` and commit the
    /// resulting [`MergeGateVerdict`] as an Aspen dataspace assertion.
    pub fn evaluate_and_record_merge(
        &mut self,
        input: &MergeTrainInput,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        self.apply(SdlcCommand::RecordMergeVerdict(evaluate_merge_gate(input)?))
    }

    /// Produce a deterministic read-only [`SdlcDataspaceSnapshot`] for `kiln-projections`.
    pub fn snapshot(&self) -> SdlcDataspaceSnapshot {
        let snap = self.dataspace.snapshot();
        SdlcDataspaceSnapshot {
            cluster_id: self.partitions.cluster_id().to_string(),
            actor_id: self.actor_id.clone(),
            sequence: self.sequence,
            current_fence: self.claims.current_fence(),
            active_claims: self.claims.active_claims().cloned().collect(),
            host_drains: self.drains.clone(),
            merge_verdicts: self.merge_verdicts.clone(),
            dataspace_snapshot_ref: snap.snapshot_ref(),
            state_digest: Blake3Hex64::hash_bytes(&snap.canonical_bytes()),
            assertion_count: self.dataspace.live_assertions().len(),
        }
    }

    pub const fn claims(&self) -> &ClaimRegistry {
        &self.claims
    }

    pub const fn host_drains(&self) -> &BTreeMap<String, HostDrainState> {
        &self.drains
    }

    pub fn host_drain(&self, host: &str) -> Option<&HostDrainState> {
        self.drains.get(host)
    }

    pub const fn merge_verdicts(&self) -> &BTreeMap<String, MergeGateVerdict> {
        &self.merge_verdicts
    }

    pub fn merge_verdict(&self, change_id: &str) -> Option<&MergeGateVerdict> {
        self.merge_verdicts.get(change_id)
    }

    pub const fn dataspace(&self) -> &RuntimeState {
        &self.dataspace
    }

    pub const fn partitions(&self) -> &SdlcPartitionRouter {
        &self.partitions
    }

    pub const fn partitions_mut(&mut self) -> &mut SdlcPartitionRouter {
        &mut self.partitions
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Encode a transition receipt's canonical Preserves assertion into a validated Multi-Raft
    /// [`PartitionTransportFrame`] scoped to `receipt.partition`.
    // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
    pub fn encode_receipt_transport_frame(
        &self,
        receipt: &SdlcTransitionReceipt,
    ) -> Result<PartitionTransportFrame, ActorError> {
        let bytes = encode_canonical(&receipt.emitted_assertion);
        Ok(encode_partition_transport_frame(
            &self.partitions,
            receipt.partition,
            &bytes,
        )?)
    }

    /// Validate an incoming [`PartitionTransportFrame`] fail-closed against this actor's router.
    // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
    pub fn validate_transport_frame(
        &self,
        frame: &PartitionTransportFrame,
    ) -> Result<(), ActorError> {
        Ok(validate_partition_transport_frame(&self.partitions, frame)?)
    }

    fn apply_claim_command(
        &mut self,
        cause: &str,
        command: SdlcCommand,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        use SdlcCommand as C;
        use SdlcTransitionOutcome as O;
        let (lease, outcome) = match command {
            C::ReleaseClaim {
                claim_id,
                expected_fence,
            } => {
                return self.apply_release_claim(cause, &claim_id, expected_fence);
            }
            C::AcquireClaim(req) => {
                let lease = self.claims.claim(req)?;
                self.reconcile_expired_claim_assertions(cause)?;
                (lease.clone(), O::ClaimAcquired(lease))
            }
            C::RecordTouched {
                claim_id,
                expected_fence,
                units,
            } => {
                let lease = self
                    .claims
                    .record_touched(&claim_id, expected_fence, units)?
                    .clone();
                (lease.clone(), O::ClaimTouched(lease))
            }
            C::RenewClaim {
                claim_id,
                expected_fence,
                extend_ms,
                now_ms,
            } => {
                let lease = self
                    .claims
                    .renew(&claim_id, expected_fence, extend_ms, now_ms)?;
                self.reconcile_expired_claim_assertions(cause)?;
                (lease.clone(), O::ClaimRenewed(lease))
            }
            C::TransferClaimHost {
                claim_id,
                expected_fence,
                destination_host,
            } => {
                let xfer =
                    self.claims
                        .transfer_host(&claim_id, expected_fence, &destination_host)?;
                let lease = self
                    .claims
                    .active_claims()
                    .find(|l| l.id == claim_id)
                    .cloned()
                    .ok_or_else(|| ClaimError::NotFound(claim_id.0.clone()))?;
                (lease, O::ClaimTransferred(xfer))
            }
            _ => return Err(ActorError::EmptyActorId),
        };
        let packed = encode_claim_assertion(&lease);
        self.commit_assertion(AssertionKey::Claim(lease.id), packed, cause, outcome)
    }

    fn apply_release_claim(
        &mut self,
        cause: &str,
        claim_id: &ClaimId,
        expected_fence: u64,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let released = self.claims.release(claim_id, expected_fence)?;
        if let Some(prev) = self
            .assertions
            .remove(&AssertionKey::Claim(claim_id.clone()))
        {
            self.apply_runtime_step(false, prev, cause)?;
        }
        let marker = RuntimeValue::new(encode_claim_released_assertion(&released));
        Ok(self.finalize_receipt(
            SdlcPartition::Claims,
            &marker,
            SdlcTransitionOutcome::ClaimReleased(released),
        ))
    }

    fn apply_drain_command(
        &mut self,
        cause: &str,
        command: SdlcCommand,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        use SdlcCommand as C;
        use SdlcTransitionOutcome as O;
        match command {
            C::StartDrain(req) => {
                let plan = HostDrainPlan::plan(&req)?;
                if self.drains.get(&plan.host).is_some_and(|e| {
                    matches!(
                        e.outcome,
                        DrainOutcome::InProgress | DrainOutcome::HaltedUncertain
                    )
                }) {
                    return Err(ActorError::DrainAlreadyActive(plan.host));
                }
                let state = HostDrainState::start(plan.clone());
                self.drains.insert(plan.host.clone(), state.clone());
                let packed = encode_drain_assertion(&state);
                self.commit_assertion(
                    AssertionKey::Drain(plan.host.clone()),
                    packed,
                    cause,
                    O::DrainStarted(plan),
                )
            }
            C::ObserveDrainStage {
                host,
                stage,
                status,
            } => self.apply_drain_mutation(cause, &host, |d, _| {
                d.observe_stage(stage, status)?;
                Ok(O::DrainStageObserved {
                    host: host.clone(),
                    stage,
                    status,
                    outcome: d.outcome,
                })
            }),
            C::VerifyDrainEvacuation { host } => self.apply_drain_mutation(cause, &host, |d, c| {
                d.verify_evacuation(c)?;
                Ok(O::DrainEvacuationVerified {
                    host: host.clone(),
                    ready_for_maintenance: d.ready_for_maintenance(),
                })
            }),
            C::TransferDrainClaims { host } => self.apply_transfer_drain_claims(cause, &host),
            _ => Err(ActorError::EmptyActorId),
        }
    }

    fn apply_transfer_drain_claims(
        &mut self,
        cause: &str,
        host: &str,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let ids: Vec<ClaimId> = self
            .claims
            .claims_on_host(host)
            .into_iter()
            .map(|l| l.id.clone())
            .collect();
        let (transferred_count, destination_host, updated) = {
            let d = self
                .drains
                .get_mut(host)
                .ok_or_else(|| ActorError::DrainNotFound(host.to_string()))?;
            let count = d.transfer_all_host_claims(&mut self.claims)?;
            (count, d.plan.destination_host.clone(), d.clone())
        };
        for id in ids {
            let found = self.claims.active_claims().find(|l| l.id == id).cloned();
            if let Some(lease) = found {
                let val = RuntimeValue::new(encode_claim_assertion(&lease));
                self.replace_assertion(AssertionKey::Claim(id), val, cause)?;
            }
        }
        let outcome = SdlcTransitionOutcome::DrainClaimsTransferred {
            host: host.to_string(),
            destination_host,
            transferred_count,
        };
        self.commit_assertion(
            AssertionKey::Drain(host.to_string()),
            encode_drain_assertion(&updated),
            cause,
            outcome,
        )
    }

    fn apply_verdict_command(
        &mut self,
        cause: &str,
        command: SdlcCommand,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let SdlcCommand::RecordMergeVerdict(verdict) = command else {
            return Err(ActorError::EmptyActorId);
        };
        if verdict.change_id.trim().is_empty() {
            return Err(ActorError::EmptyMergeVerdictChangeId);
        }
        let key = AssertionKey::Verdict(verdict.change_id.clone());
        let packed = encode_merge_verdict_assertion(&verdict);
        self.merge_verdicts
            .insert(verdict.change_id.clone(), verdict.clone());
        self.commit_assertion(
            key,
            packed,
            cause,
            SdlcTransitionOutcome::MergeVerdictRecorded(verdict),
        )
    }

    fn apply_drain_mutation(
        &mut self,
        cause: &str,
        host: &str,
        mutate: impl FnOnce(
            &mut HostDrainState,
            &ClaimRegistry,
        ) -> Result<SdlcTransitionOutcome, ActorError>,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let (outcome, updated) = {
            let d = self
                .drains
                .get_mut(host)
                .ok_or_else(|| ActorError::DrainNotFound(host.to_string()))?;
            (mutate(d, &self.claims)?, d.clone())
        };
        self.commit_assertion(
            AssertionKey::Drain(host.to_string()),
            encode_drain_assertion(&updated),
            cause,
            outcome,
        )
    }

    fn commit_assertion(
        &mut self,
        key: AssertionKey,
        packed: PackedValue,
        cause: &str,
        outcome: SdlcTransitionOutcome,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let partition = key.partition();
        let value = RuntimeValue::new(packed);
        self.replace_assertion(key, value.clone(), cause)?;
        Ok(self.finalize_receipt(partition, &value, outcome))
    }

    fn replace_assertion(
        &mut self,
        key: AssertionKey,
        next: RuntimeValue,
        cause: &str,
    ) -> Result<(), ActorError> {
        if let Some(prev) = self.assertions.remove(&key)
            && prev != next
        {
            self.apply_runtime_step(false, prev, cause)?;
        }
        self.apply_runtime_step(true, next.clone(), cause)?;
        self.assertions.insert(key, next);
        Ok(())
    }

    fn reconcile_expired_claim_assertions(&mut self, cause: &str) -> Result<(), ActorError> {
        let active: BTreeSet<ClaimId> = self.claims.active_claims().map(|l| l.id.clone()).collect();
        let stale: Vec<AssertionKey> = self
            .assertions
            .keys()
            .filter(|k| matches!(k, AssertionKey::Claim(id) if !active.contains(id)))
            .cloned()
            .collect();
        for key in stale {
            if let Some(prev) = self.assertions.remove(&key) {
                self.apply_runtime_step(false, prev, cause)?;
            }
        }
        Ok(())
    }

    fn apply_runtime_step(
        &mut self,
        is_assert: bool,
        value: RuntimeValue,
        cause: &str,
    ) -> Result<(), ActorError> {
        let actor = self.actor_id.clone();
        let (step, suffix) = if is_assert {
            (RuntimeStep::Assert { actor, value }, "")
        } else {
            (RuntimeStep::Retract { actor, value }, ".retract")
        };
        let label = format!("{cause}{suffix}#{}", self.sequence + 1);
        self.dataspace
            .apply_step_with_cause(&step, &RuntimeTurnCause::external(&label))?;
        Ok(())
    }

    fn finalize_receipt(
        &mut self,
        partition: SdlcPartition,
        emitted: &RuntimeValue,
        outcome: SdlcTransitionOutcome,
    ) -> SdlcTransitionReceipt {
        self.sequence = self.sequence.saturating_add(1);
        let assertion = RuntimeAssertion {
            actor: self.actor_id.clone(),
            value: emitted.clone(),
            facet: None,
        };
        SdlcTransitionReceipt {
            partition,
            sequence: self.sequence,
            emitted_assertion: emitted.as_packed().clone(),
            assertion_ref: assertion.assertion_ref(),
            value_ref: emitted.value_ref().to_string(),
            assertion_digest: Blake3Hex64::hash_bytes(emitted.canonical_bytes()),
            state_digest: Blake3Hex64::hash_bytes(&self.dataspace.snapshot().canonical_bytes()),
            live_assertion_count: self.dataspace.live_assertions().len(),
            outcome,
        }
    }
}
