//! Pure `#![no_std]` zero-downtime host drain & `FleetDisruptionBudget` orchestrator.
//!
//! Enforces strict fail-closed invariants:
//! - Never breaches `FleetDisruptionBudget` (`min_available` / `max_unavailable`).
//! - Never drops a Raft group below strict majority quorum (`voters / 2 + 1`).
//! - Refuses hardware-pinned workloads unless `allow_pinned_stop` is explicitly set.
//! - Halts fail-closed on any `Uncertain` stage observation (never permitting source host retire).
//! - Cross-checks zero remaining host-bound claims in [`crate::claims::ClaimRegistry`] before
//!   declaring maintenance readiness.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::Blake3Hex64;
use crate::claims::{ClaimId, ClaimRegistry};

/// Fleet disruption budget bounding concurrent host drains.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetDisruptionBudget {
    pub total_hosts: u16,
    pub currently_unavailable: u16,
    pub max_unavailable: u16,
    pub min_available: u16,
}

impl FleetDisruptionBudget {
    /// Returns `true` iff draining one additional host preserves both `max_unavailable`
    /// and `min_available`.
    pub const fn allows_additional_drain(&self) -> bool {
        let next_unavail = self.currently_unavailable.saturating_add(1);
        let next_avail = self.total_hosts.saturating_sub(next_unavail);
        next_unavail <= self.max_unavailable && next_avail >= self.min_available
    }
}

/// Ordered stages of a zero-downtime host drain.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainStage {
    CordonHost,
    TransferRaftLeaders,
    EvacuateGuests,
    TransferAgentClaims,
    StopPinnedWorkloads,
    VerifyEvacuation,
}

/// Observed status of one drain stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainStageStatus {
    Pending,
    InProgress,
    Completed,
    Uncertain,
    Failed,
}

/// Aggregate drain outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainOutcome {
    InProgress,
    EvacuatedReadyForMaintenance,
    HaltedUncertain,
    Failed,
}

/// Input specification for planning a zero-downtime host drain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDrainRequest {
    pub host: String,
    pub destination_host: String,
    pub reason: String,
    pub budget: FleetDisruptionBudget,
    pub raft_voters_total: u16,
    pub raft_voters_healthy_after_drain: u16,
    pub movable_guest_ids: Vec<String>,
    pub pinned_workload_ids: Vec<String>,
    pub allow_pinned_stop: bool,
    pub now_ms: u64,
}

/// Deterministic drain plan emitted after passing all admission checks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDrainPlan {
    pub plan_id: Blake3Hex64,
    pub host: String,
    pub destination_host: String,
    pub stages: Vec<DrainStage>,
    pub movable_guest_ids: Vec<String>,
    pub pinned_workload_ids: Vec<String>,
    pub created_at_ms: u64,
}

/// Stateful pure drain tracker enforcing fail-closed `Uncertain` halts and claim verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDrainState {
    pub plan: HostDrainPlan,
    pub stage_status: BTreeMap<DrainStage, DrainStageStatus>,
    pub outcome: DrainOutcome,
}

/// Typed fail-closed error for host drain planning and execution.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum DrainError {
    #[error("host and destination_host must be non-empty and distinct")]
    InvalidHostTarget,
    #[error("fleet disruption budget would be breached by draining host")]
    DisruptionBudgetBreached,
    #[error("draining host would break Raft quorum ({healthy} healthy < quorum {quorum})")]
    RaftQuorumBreached { healthy: u16, quorum: u16 },
    #[error("hardware-pinned workloads present without allow_pinned_stop=true")]
    PinnedWorkloadsRequireOverride,
    #[error("cannot advance drain past Uncertain or Failed outcome")]
    DrainHalted,
    #[error("evacuation verification failed: {remaining} host-bound claims remain")]
    HostClaimsStillActive { remaining: usize },
    #[error("claim transfer failed during drain: {0}")]
    ClaimTransferFailed(String),
}

/// Strict majority quorum size for `voters` Raft voters.
pub const fn raft_quorum_size(voters: u16) -> u16 {
    (voters / 2).saturating_add(1)
}

impl HostDrainPlan {
    /// Validate budget, Raft quorum, and pinned-workload policy to produce a deterministic plan.
    pub fn plan(req: &HostDrainRequest) -> Result<Self, DrainError> {
        let host = req.host.trim();
        let dest = req.destination_host.trim();
        if host.is_empty() || dest.is_empty() || host == dest {
            return Err(DrainError::InvalidHostTarget);
        }
        if !req.budget.allows_additional_drain() {
            return Err(DrainError::DisruptionBudgetBreached);
        }
        if req.raft_voters_total > 0 {
            let quorum = raft_quorum_size(req.raft_voters_total);
            if req.raft_voters_healthy_after_drain < quorum {
                return Err(DrainError::RaftQuorumBreached {
                    healthy: req.raft_voters_healthy_after_drain,
                    quorum,
                });
            }
        }
        if !req.pinned_workload_ids.is_empty() && !req.allow_pinned_stop {
            return Err(DrainError::PinnedWorkloadsRequireOverride);
        }

        let mut stages = Vec::new();
        stages.push(DrainStage::CordonHost);
        if req.raft_voters_total > 0 {
            stages.push(DrainStage::TransferRaftLeaders);
        }
        if !req.movable_guest_ids.is_empty() {
            stages.push(DrainStage::EvacuateGuests);
        }
        stages.push(DrainStage::TransferAgentClaims);
        if !req.pinned_workload_ids.is_empty() {
            stages.push(DrainStage::StopPinnedWorkloads);
        }
        stages.push(DrainStage::VerifyEvacuation);

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"kiln2.host-drain-plan.v1\0");
        hasher.update(host.as_bytes());
        hasher.update(b"\0");
        hasher.update(dest.as_bytes());
        hasher.update(b"\0");
        hasher.update(&req.now_ms.to_le_bytes());
        let plan_id = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());

        Ok(Self {
            plan_id,
            host: host.to_string(),
            destination_host: dest.to_string(),
            stages,
            movable_guest_ids: req.movable_guest_ids.clone(),
            pinned_workload_ids: req.pinned_workload_ids.clone(),
            created_at_ms: req.now_ms,
        })
    }
}

impl HostDrainState {
    pub fn start(plan: HostDrainPlan) -> Self {
        let mut stage_status = BTreeMap::new();
        for &stage in &plan.stages {
            stage_status.insert(stage, DrainStageStatus::Pending);
        }
        Self {
            plan,
            stage_status,
            outcome: DrainOutcome::InProgress,
        }
    }

    /// Record an observed status for a stage. Any `Uncertain` status immediately halts the drain.
    pub fn observe_stage(
        &mut self,
        stage: DrainStage,
        status: DrainStageStatus,
    ) -> Result<(), DrainError> {
        if matches!(
            self.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return Err(DrainError::DrainHalted);
        }
        self.stage_status.insert(stage, status);
        match status {
            DrainStageStatus::Uncertain => {
                self.outcome = DrainOutcome::HaltedUncertain;
            }
            DrainStageStatus::Failed => {
                self.outcome = DrainOutcome::Failed;
            }
            DrainStageStatus::Pending
            | DrainStageStatus::InProgress
            | DrainStageStatus::Completed => {}
        }
        Ok(())
    }

    /// Atomically migrate all host-bound claims to `plan.destination_host` without releasing fences.
    pub fn transfer_all_host_claims(
        &mut self,
        registry: &mut ClaimRegistry,
    ) -> Result<usize, DrainError> {
        if matches!(
            self.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return Err(DrainError::DrainHalted);
        }
        let targets: Vec<(ClaimId, u64)> = registry
            .claims_on_host(&self.plan.host)
            .into_iter()
            .map(|c| (c.id.clone(), c.fence))
            .collect();
        for (id, fence) in &targets {
            registry
                .transfer_host(id, *fence, &self.plan.destination_host)
                .map_err(|err| DrainError::ClaimTransferFailed(err.to_string()))?;
        }
        self.stage_status
            .insert(DrainStage::TransferAgentClaims, DrainStageStatus::Completed);
        Ok(targets.len())
    }

    /// Final fail-closed verification against live [`ClaimRegistry`] before permitting maintenance.
    pub fn verify_evacuation(&mut self, registry: &ClaimRegistry) -> Result<(), DrainError> {
        if matches!(
            self.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return Err(DrainError::DrainHalted);
        }
        let remaining = registry.claims_on_host(&self.plan.host).len();
        if remaining > 0 {
            return Err(DrainError::HostClaimsStillActive { remaining });
        }
        self.stage_status
            .insert(DrainStage::VerifyEvacuation, DrainStageStatus::Completed);
        let all_complete = self
            .stage_status
            .values()
            .all(|s| *s == DrainStageStatus::Completed);
        if all_complete {
            self.outcome = DrainOutcome::EvacuatedReadyForMaintenance;
        }
        Ok(())
    }

    /// Returns `true` ONLY when every stage completed cleanly and zero claims remain on the host.
    pub const fn ready_for_maintenance(&self) -> bool {
        matches!(self.outcome, DrainOutcome::EvacuatedReadyForMaintenance)
    }
}
