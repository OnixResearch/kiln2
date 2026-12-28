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
use molten_raft_core::model::RaftEngineProfile;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::partitions::{PartitionError, SdlcPartition, SdlcPartitionRouter};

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

/// Encode a live [`ClaimLease`] into a canonical Aspen [`PackedValue`] dataspace assertion.
pub fn encode_claim_assertion(lease: &ClaimLease) -> PackedValue {
    let (_, domain_id) = encode_claim_preserves(lease);
    let scopes: Vec<PackedValue> = lease
        .scopes
        .iter()
        .map(|s| record("claim-scope", vec![string(&s.target), string(&s.unit)]))
        .collect();
    let touched: Vec<PackedValue> = lease
        .touched_units
        .iter()
        .map(|s| record("claim-scope", vec![string(&s.target), string(&s.unit)]))
        .collect();

    record(
        "kiln2.aspen.claim-lease.v1",
        vec![
            string(&lease.id.0),
            string(&lease.holder.session_id),
            string(&lease.holder.host),
            sequence(scopes),
            sequence(touched),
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
    let stages: Vec<PackedValue> = drain
        .plan
        .stages
        .iter()
        .map(|stage| string(drain_stage_label(*stage)))
        .collect();
    let statuses: Vec<PackedValue> = drain
        .stage_status
        .iter()
        .map(|(stage, status)| {
            record(
                "drain-stage-status",
                vec![
                    string(drain_stage_label(*stage)),
                    string(drain_stage_status_label(*status)),
                ],
            )
        })
        .collect();
    let guests: Vec<PackedValue> = drain.plan.movable_guest_ids.iter().map(string).collect();
    let pinned: Vec<PackedValue> = drain.plan.pinned_workload_ids.iter().map(string).collect();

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
            sequence(guests),
            sequence(pinned),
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

/// Pure `#![no_std]` Aspen Multi-Raft Dataspace actor hosting `kiln-domain` SDLC state machines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcDataspaceActor {
    actor_id: String,
    partitions: SdlcPartitionRouter,
    dataspace: RuntimeState,
    claims: ClaimRegistry,
    drains: BTreeMap<String, HostDrainState>,
    merge_verdicts: BTreeMap<String, MergeGateVerdict>,
    claim_assertions: BTreeMap<ClaimId, RuntimeValue>,
    drain_assertions: BTreeMap<String, RuntimeValue>,
    verdict_assertions: BTreeMap<String, RuntimeValue>,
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
            claim_assertions: BTreeMap::new(),
            drain_assertions: BTreeMap::new(),
            verdict_assertions: BTreeMap::new(),
            sequence: 0,
        })
    }

    /// Execute one authoritative [`SdlcCommand`], committing canonical Preserves assertions into
    /// Aspen's [`RuntimeState`] and returning a deterministic [`SdlcTransitionReceipt`].
    pub fn apply(&mut self, command: SdlcCommand) -> Result<SdlcTransitionReceipt, ActorError> {
        let partition = command.partition();
        let cause = command.cause_label();
        match command {
            SdlcCommand::AcquireClaim(req) => self.apply_acquire_claim(partition, cause, req),
            SdlcCommand::RecordTouched {
                claim_id,
                expected_fence,
                units,
            } => self.apply_record_touched(partition, cause, &claim_id, expected_fence, units),
            SdlcCommand::RenewClaim {
                claim_id,
                expected_fence,
                extend_ms,
                now_ms,
            } => self.apply_renew_claim(
                partition,
                cause,
                &claim_id,
                expected_fence,
                extend_ms,
                now_ms,
            ),
            SdlcCommand::TransferClaimHost {
                claim_id,
                expected_fence,
                destination_host,
            } => self.apply_transfer_claim_host(
                partition,
                cause,
                &claim_id,
                expected_fence,
                &destination_host,
            ),
            SdlcCommand::ReleaseClaim {
                claim_id,
                expected_fence,
            } => self.apply_release_claim(partition, cause, &claim_id, expected_fence),
            SdlcCommand::StartDrain(req) => self.apply_start_drain(partition, cause, &req),
            SdlcCommand::ObserveDrainStage {
                host,
                stage,
                status,
            } => self.apply_observe_drain_stage(partition, cause, &host, stage, status),
            SdlcCommand::TransferDrainClaims { host } => {
                self.apply_transfer_drain_claims(partition, cause, &host)
            }
            SdlcCommand::VerifyDrainEvacuation { host } => {
                self.apply_verify_drain_evacuation(partition, cause, &host)
            }
            SdlcCommand::RecordMergeVerdict(verdict) => {
                self.apply_record_merge_verdict(partition, cause, verdict)
            }
        }
    }

    /// Evaluate a [`MergeTrainInput`] through `kiln_domain::evaluate_merge_gate` and commit the
    /// resulting [`MergeGateVerdict`] as an Aspen dataspace assertion.
    pub fn evaluate_and_record_merge(
        &mut self,
        input: &MergeTrainInput,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let verdict = evaluate_merge_gate(input)?;
        self.apply(SdlcCommand::RecordMergeVerdict(verdict))
    }

    /// Produce a deterministic read-only [`SdlcDataspaceSnapshot`] for `kiln-projections`.
    pub fn snapshot(&self) -> SdlcDataspaceSnapshot {
        let runtime_snap = self.dataspace.snapshot();
        let dataspace_snapshot_ref = runtime_snap.snapshot_ref();
        let state_digest = Blake3Hex64::hash_bytes(&runtime_snap.canonical_bytes());
        SdlcDataspaceSnapshot {
            cluster_id: self.partitions.cluster_id().to_string(),
            actor_id: self.actor_id.clone(),
            sequence: self.sequence,
            current_fence: self.claims.current_fence(),
            active_claims: self.claims.active_claims().cloned().collect(),
            host_drains: self.drains.clone(),
            merge_verdicts: self.merge_verdicts.clone(),
            dataspace_snapshot_ref,
            state_digest,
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

    fn apply_acquire_claim(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        req: ClaimRequest,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let lease = self.claims.claim(req)?;
        self.reconcile_expired_claim_assertions(cause)?;
        let value = RuntimeValue::new(encode_claim_assertion(&lease));
        self.replace_claim_assertion(&lease.id, value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &value,
            SdlcTransitionOutcome::ClaimAcquired(lease),
        ))
    }

    fn apply_record_touched(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        claim_id: &ClaimId,
        expected_fence: u64,
        units: BTreeSet<ClaimScope>,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let lease = self
            .claims
            .record_touched(claim_id, expected_fence, units)?
            .clone();
        let value = RuntimeValue::new(encode_claim_assertion(&lease));
        self.replace_claim_assertion(&lease.id, value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &value,
            SdlcTransitionOutcome::ClaimTouched(lease),
        ))
    }

    fn apply_renew_claim(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        claim_id: &ClaimId,
        expected_fence: u64,
        extend_ms: u64,
        now_ms: u64,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let lease = self
            .claims
            .renew(claim_id, expected_fence, extend_ms, now_ms)?;
        self.reconcile_expired_claim_assertions(cause)?;
        let value = RuntimeValue::new(encode_claim_assertion(&lease));
        self.replace_claim_assertion(&lease.id, value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &value,
            SdlcTransitionOutcome::ClaimRenewed(lease),
        ))
    }

    fn apply_transfer_claim_host(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        claim_id: &ClaimId,
        expected_fence: u64,
        destination_host: &str,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let outcome = self
            .claims
            .transfer_host(claim_id, expected_fence, destination_host)?;
        let updated = self
            .claims
            .active_claims()
            .find(|lease| lease.id == *claim_id)
            .cloned()
            .ok_or_else(|| ClaimError::NotFound(claim_id.0.clone()))?;
        let value = RuntimeValue::new(encode_claim_assertion(&updated));
        self.replace_claim_assertion(claim_id, value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &value,
            SdlcTransitionOutcome::ClaimTransferred(outcome),
        ))
    }

    fn apply_release_claim(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        claim_id: &ClaimId,
        expected_fence: u64,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let released = self.claims.release(claim_id, expected_fence)?;
        if let Some(previous) = self.claim_assertions.remove(claim_id) {
            self.retract_runtime_value(previous, cause)?;
        }
        let marker = RuntimeValue::new(encode_claim_released_assertion(&released));
        Ok(self.finalize_receipt(
            partition,
            &marker,
            SdlcTransitionOutcome::ClaimReleased(released),
        ))
    }

    fn apply_start_drain(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        req: &HostDrainRequest,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let plan = HostDrainPlan::plan(req)?;
        if let Some(existing) = self.drains.get(&plan.host)
            && matches!(
                existing.outcome,
                DrainOutcome::InProgress | DrainOutcome::HaltedUncertain
            )
        {
            return Err(ActorError::DrainAlreadyActive(plan.host));
        }
        let state = HostDrainState::start(plan.clone());
        let value = RuntimeValue::new(encode_drain_assertion(&state));
        self.replace_drain_assertion(&plan.host, value.clone(), cause)?;
        self.drains.insert(plan.host.clone(), state);
        Ok(self.finalize_receipt(partition, &value, SdlcTransitionOutcome::DrainStarted(plan)))
    }

    fn apply_observe_drain_stage(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        host: &str,
        stage: DrainStage,
        status: DrainStageStatus,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let drain = self
            .drains
            .get_mut(host)
            .ok_or_else(|| ActorError::DrainNotFound(host.to_string()))?;
        drain.observe_stage(stage, status)?;
        let outcome = drain.outcome;
        let snapshot_state = drain.clone();
        let value = RuntimeValue::new(encode_drain_assertion(&snapshot_state));
        self.replace_drain_assertion(host, value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &value,
            SdlcTransitionOutcome::DrainStageObserved {
                host: host.to_string(),
                stage,
                status,
                outcome,
            },
        ))
    }

    fn apply_transfer_drain_claims(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        host: &str,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let target_ids: Vec<ClaimId> = self
            .claims
            .claims_on_host(host)
            .into_iter()
            .map(|lease| lease.id.clone())
            .collect();
        let (transferred_count, destination_host, updated_drain) = {
            let drain = self
                .drains
                .get_mut(host)
                .ok_or_else(|| ActorError::DrainNotFound(host.to_string()))?;
            let count = drain.transfer_all_host_claims(&mut self.claims)?;
            (count, drain.plan.destination_host.clone(), drain.clone())
        };

        for claim_id in &target_ids {
            let updated_lease = self
                .claims
                .active_claims()
                .find(|lease| lease.id == *claim_id)
                .cloned();
            if let Some(updated_lease) = updated_lease {
                let claim_value = RuntimeValue::new(encode_claim_assertion(&updated_lease));
                self.replace_claim_assertion(claim_id, claim_value, cause)?;
            }
        }

        let drain_value = RuntimeValue::new(encode_drain_assertion(&updated_drain));
        self.replace_drain_assertion(host, drain_value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &drain_value,
            SdlcTransitionOutcome::DrainClaimsTransferred {
                host: host.to_string(),
                destination_host,
                transferred_count,
            },
        ))
    }

    fn apply_verify_drain_evacuation(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        host: &str,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        let (ready_for_maintenance, updated_drain) = {
            let drain = self
                .drains
                .get_mut(host)
                .ok_or_else(|| ActorError::DrainNotFound(host.to_string()))?;
            drain.verify_evacuation(&self.claims)?;
            (drain.ready_for_maintenance(), drain.clone())
        };
        let drain_value = RuntimeValue::new(encode_drain_assertion(&updated_drain));
        self.replace_drain_assertion(host, drain_value.clone(), cause)?;
        Ok(self.finalize_receipt(
            partition,
            &drain_value,
            SdlcTransitionOutcome::DrainEvacuationVerified {
                host: host.to_string(),
                ready_for_maintenance,
            },
        ))
    }

    fn apply_record_merge_verdict(
        &mut self,
        partition: SdlcPartition,
        cause: &str,
        verdict: MergeGateVerdict,
    ) -> Result<SdlcTransitionReceipt, ActorError> {
        if verdict.change_id.trim().is_empty() {
            return Err(ActorError::EmptyMergeVerdictChangeId);
        }
        let value = RuntimeValue::new(encode_merge_verdict_assertion(&verdict));
        if let Some(previous) = self.verdict_assertions.remove(&verdict.change_id)
            && previous != value
        {
            self.retract_runtime_value(previous, cause)?;
        }
        self.assert_runtime_value(value.clone(), cause)?;
        self.verdict_assertions
            .insert(verdict.change_id.clone(), value.clone());
        self.merge_verdicts
            .insert(verdict.change_id.clone(), verdict.clone());
        Ok(self.finalize_receipt(
            partition,
            &value,
            SdlcTransitionOutcome::MergeVerdictRecorded(verdict),
        ))
    }

    fn replace_claim_assertion(
        &mut self,
        claim_id: &ClaimId,
        next: RuntimeValue,
        cause: &str,
    ) -> Result<(), ActorError> {
        if let Some(previous) = self.claim_assertions.remove(claim_id)
            && previous != next
        {
            self.retract_runtime_value(previous, cause)?;
        }
        self.assert_runtime_value(next.clone(), cause)?;
        self.claim_assertions.insert(claim_id.clone(), next);
        Ok(())
    }

    fn replace_drain_assertion(
        &mut self,
        host: &str,
        next: RuntimeValue,
        cause: &str,
    ) -> Result<(), ActorError> {
        if let Some(previous) = self.drain_assertions.remove(host)
            && previous != next
        {
            self.retract_runtime_value(previous, cause)?;
        }
        self.assert_runtime_value(next.clone(), cause)?;
        self.drain_assertions.insert(host.to_string(), next);
        Ok(())
    }

    fn reconcile_expired_claim_assertions(&mut self, cause: &str) -> Result<(), ActorError> {
        let active_ids: BTreeSet<ClaimId> = self
            .claims
            .active_claims()
            .map(|lease| lease.id.clone())
            .collect();
        let stale_ids: Vec<ClaimId> = self
            .claim_assertions
            .keys()
            .filter(|id| !active_ids.contains(*id))
            .cloned()
            .collect();
        for id in stale_ids {
            if let Some(previous) = self.claim_assertions.remove(&id) {
                self.retract_runtime_value(previous, cause)?;
            }
        }
        Ok(())
    }

    fn assert_runtime_value(&mut self, value: RuntimeValue, cause: &str) -> Result<(), ActorError> {
        let step = RuntimeStep::Assert {
            actor: self.actor_id.clone(),
            value,
        };
        let label = format!("{cause}#{}", self.sequence + 1);
        let turn_cause = RuntimeTurnCause::external(&label);
        self.dataspace.apply_step_with_cause(&step, &turn_cause)?;
        Ok(())
    }

    fn retract_runtime_value(
        &mut self,
        value: RuntimeValue,
        cause: &str,
    ) -> Result<(), ActorError> {
        let step = RuntimeStep::Retract {
            actor: self.actor_id.clone(),
            value,
        };
        let label = format!("{cause}.retract#{}", self.sequence + 1);
        let turn_cause = RuntimeTurnCause::external(&label);
        self.dataspace.apply_step_with_cause(&step, &turn_cause)?;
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
        let assertion_ref = assertion.assertion_ref();
        let value_ref = emitted.value_ref().to_string();
        let assertion_digest = Blake3Hex64::hash_bytes(emitted.canonical_bytes());
        let state_digest = Blake3Hex64::hash_bytes(&self.dataspace.snapshot().canonical_bytes());
        SdlcTransitionReceipt {
            partition,
            sequence: self.sequence,
            emitted_assertion: emitted.as_packed().clone(),
            assertion_ref,
            value_ref,
            assertion_digest,
            state_digest,
            live_assertion_count: self.dataspace.live_assertions().len(),
            outcome,
        }
    }
}
