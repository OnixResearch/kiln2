//! Pure `#![no_std]` zero-downtime host drain & `FleetDisruptionBudget` orchestrator.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::{Blake3Hex64, domain_hash_parts};
use crate::claims::{ClaimId, ClaimRegistry};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetDisruptionBudget {
    pub total_hosts: u16,
    pub currently_unavailable: u16,
    pub max_unavailable: u16,
    pub min_available: u16,
}
impl FleetDisruptionBudget {
    pub const fn allows_additional_drain(&self) -> bool {
        let next_unavail = self.currently_unavailable.saturating_add(1);
        let next_avail = self.total_hosts.saturating_sub(next_unavail);
        next_unavail <= self.max_unavailable && next_avail >= self.min_available
    }
}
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainStageStatus {
    Pending,
    InProgress,
    Completed,
    Uncertain,
    Failed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainOutcome {
    InProgress,
    EvacuatedReadyForMaintenance,
    HaltedUncertain,
    Failed,
}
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
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDrainState {
    pub plan: HostDrainPlan,
    pub stage_status: BTreeMap<DrainStage, DrainStageStatus>,
    pub outcome: DrainOutcome,
}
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
pub const fn raft_quorum_size(voters: u16) -> u16 {
    (voters / 2).saturating_add(1)
}
impl HostDrainPlan {
    pub fn plan(req: &HostDrainRequest) -> Result<Self, DrainError> {
        let (host, dest) = (req.host.trim(), req.destination_host.trim());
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
        let mut stages = alloc::vec![DrainStage::CordonHost];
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
        let plan_id = Blake3Hex64::hash_bytes(&domain_hash_parts(&[
            b"kiln2.host-drain-plan.v1\0",
            host.as_bytes(),
            b"\0",
            dest.as_bytes(),
            b"\0",
            &req.now_ms.to_le_bytes(),
        ]));
        Ok(Self {
            plan_id,
            host: host.into(),
            destination_host: dest.into(),
            stages,
            movable_guest_ids: req.movable_guest_ids.clone(),
            pinned_workload_ids: req.pinned_workload_ids.clone(),
            created_at_ms: req.now_ms,
        })
    }
}
impl HostDrainState {
    pub fn start(plan: HostDrainPlan) -> Self {
        let stage_status = plan
            .stages
            .iter()
            .map(|&s| (s, DrainStageStatus::Pending))
            .collect();
        Self {
            plan,
            stage_status,
            outcome: DrainOutcome::InProgress,
        }
    }
    const fn ensure_not_halted(&self) -> Result<(), DrainError> {
        if matches!(
            self.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return Err(DrainError::DrainHalted);
        }
        Ok(())
    }
    pub fn observe_stage(
        &mut self,
        stage: DrainStage,
        status: DrainStageStatus,
    ) -> Result<(), DrainError> {
        self.ensure_not_halted()?;
        self.stage_status.insert(stage, status);
        match status {
            DrainStageStatus::Uncertain => self.outcome = DrainOutcome::HaltedUncertain,
            DrainStageStatus::Failed => self.outcome = DrainOutcome::Failed,
            DrainStageStatus::Pending
            | DrainStageStatus::InProgress
            | DrainStageStatus::Completed => {}
        }
        Ok(())
    }
    pub fn transfer_all_host_claims(
        &mut self,
        registry: &mut ClaimRegistry,
    ) -> Result<usize, DrainError> {
        self.ensure_not_halted()?;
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
    pub fn verify_evacuation(&mut self, registry: &ClaimRegistry) -> Result<(), DrainError> {
        self.ensure_not_halted()?;
        let remaining = registry.claims_on_host(&self.plan.host).len();
        if remaining > 0 {
            return Err(DrainError::HostClaimsStillActive { remaining });
        }
        self.stage_status
            .insert(DrainStage::VerifyEvacuation, DrainStageStatus::Completed);
        if self
            .stage_status
            .values()
            .all(|s| *s == DrainStageStatus::Completed)
        {
            self.outcome = DrainOutcome::EvacuatedReadyForMaintenance;
        }
        Ok(())
    }
    pub const fn ready_for_maintenance(&self) -> bool {
        matches!(self.outcome, DrainOutcome::EvacuatedReadyForMaintenance)
    }
}
