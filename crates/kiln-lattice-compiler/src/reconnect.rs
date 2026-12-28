//! Thin SDLC wrapper around `lattice_core::guest_reconnect` tying host-drain guest evacuations
//! to monotonic `(epoch, placement_fence)` reconnect receipts.

use kiln_domain::{Blake3Hex64, HostDrainPlan};
pub use lattice_core::guest_reconnect::{
    GUEST_RECONNECT_SCHEMA, GuestSessionBinding, ReconnectPhase, ReconnectRefusal,
    ReconnectRequest, admit_initial_binding, begin_reconnect, compute_handoff_token,
    confirm_reconnect, fence_frame, mark_reconnect_uncertain, verify_handoff_token,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Two-phase pending guest evacuation journaled prior to destination transport handshake.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingDrainReconnect {
    pub plan_id: Blake3Hex64,
    pub source_host: String,
    pub previous_epoch: u64,
    pub previous_placement_fence: u64,
    pub previous_epoch_receipt: String,
    pub request: ReconnectRequest,
    pub handoff_token: String,
    pub pending_binding: GuestSessionBinding,
}

/// Finalized monotonic `(epoch, placement_fence)` receipt emitted once destination reconnect
/// completes cleanly during a host drain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainGuestReconnectReceipt {
    pub plan_id: Blake3Hex64,
    pub source_host: String,
    pub destination_host: String,
    pub guest_id: String,
    pub previous_epoch: u64,
    pub previous_placement_fence: u64,
    pub previous_epoch_receipt: String,
    pub new_epoch: u64,
    pub new_placement_fence: u64,
    pub new_epoch_receipt: String,
    pub handoff_token: String,
    pub binding: GuestSessionBinding,
    pub receipt_digest: Blake3Hex64,
}

/// Typed fail-closed error for host-drain guest reconnect operations.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum DrainReconnectError {
    #[error("guest `{guest_id}` is not listed in host drain plan `{plan_id}`")]
    GuestNotInDrainPlan {
        guest_id: String,
        plan_id: Blake3Hex64,
    },
    #[error("binding host `{binding_host}` does not match drain source host `{plan_host}`")]
    SourceHostMismatch {
        binding_host: String,
        plan_host: String,
    },
    #[error("epoch overflow advancing past {current_epoch}")]
    EpochOverflow { current_epoch: u64 },
    #[error("guest reconnect refused by Lattice core: {0:?}")]
    Refused(ReconnectRefusal),
}

impl From<ReconnectRefusal> for DrainReconnectError {
    fn from(value: ReconnectRefusal) -> Self {
        Self::Refused(value)
    }
}

/// Format a `kiln_domain::Blake3Hex64` using the `"blake3:<64-hex>"` wire prefix required by
/// `lattice_core::guest_reconnect`.
pub fn checkpoint_digest_wire(digest: &Blake3Hex64) -> String {
    format!("blake3:{}", digest.to_hex())
}

/// Admit an initial guest session binding (`epoch = 1`) via `lattice_core::guest_reconnect`.
pub fn admit_guest_binding(
    session_id: &str,
    attempt_id: &str,
    guest_id: &str,
    host_label: &str,
    placement_fence: u64,
) -> Result<GuestSessionBinding, DrainReconnectError> {
    admit_initial_binding(
        session_id,
        attempt_id,
        guest_id,
        host_label,
        placement_fence,
    )
    .map_err(DrainReconnectError::from)
}

/// Record two-phase reconnect intent for one movable guest listed in `plan` before destination
/// handshake fires.
///
/// Enforces:
/// - `current_binding.guest_id` belongs to `plan.movable_guest_ids`.
/// - `current_binding.host_label == plan.host`.
/// - Strictly monotonic `target_epoch = current_binding.epoch + 1` (no overflow).
/// - Strictly monotonic `next_placement_fence > current_binding.placement_fence`.
pub fn begin_drain_guest_evacuation(
    plan: &HostDrainPlan,
    current_binding: &GuestSessionBinding,
    next_placement_fence: u64,
    checkpoint_digest: &Blake3Hex64,
) -> Result<PendingDrainReconnect, DrainReconnectError> {
    if !plan
        .movable_guest_ids
        .iter()
        .any(|id| id == &current_binding.guest_id)
    {
        return Err(DrainReconnectError::GuestNotInDrainPlan {
            guest_id: current_binding.guest_id.clone(),
            plan_id: plan.plan_id,
        });
    }
    if current_binding.host_label != plan.host {
        return Err(DrainReconnectError::SourceHostMismatch {
            binding_host: current_binding.host_label.clone(),
            plan_host: plan.host.clone(),
        });
    }
    let target_epoch =
        current_binding
            .epoch
            .checked_add(1)
            .ok_or(DrainReconnectError::EpochOverflow {
                current_epoch: current_binding.epoch,
            })?;

    let request = ReconnectRequest {
        session_id: current_binding.session_id.clone(),
        attempt_id: current_binding.attempt_id.clone(),
        guest_id: current_binding.guest_id.clone(),
        destination_host: plan.destination_host.clone(),
        target_epoch,
        placement_fence: next_placement_fence,
        checkpoint_digest: checkpoint_digest_wire(checkpoint_digest),
    };
    let handoff_token = compute_handoff_token(current_binding, &request);
    let pending_binding = begin_reconnect(current_binding, &request)?;

    Ok(PendingDrainReconnect {
        plan_id: plan.plan_id,
        source_host: plan.host.clone(),
        previous_epoch: current_binding.epoch,
        previous_placement_fence: current_binding.placement_fence,
        previous_epoch_receipt: current_binding.epoch_receipt.clone(),
        request,
        handoff_token,
        pending_binding,
    })
}

/// Confirm a destination guest handshake, verify the presented handoff token in constant time,
/// advance `(epoch, placement_fence)`, and emit a content-addressed [`DrainGuestReconnectReceipt`].
pub fn confirm_drain_guest_evacuation(
    pending: &PendingDrainReconnect,
    confirmed_host: &str,
    confirmed_epoch: u64,
    confirmed_fence: u64,
    presented_handoff_token: &str,
) -> Result<DrainGuestReconnectReceipt, DrainReconnectError> {
    if !constant_time_eq(
        pending.handoff_token.as_bytes(),
        presented_handoff_token.as_bytes(),
    ) {
        return Err(DrainReconnectError::Refused(
            ReconnectRefusal::HandoffTokenMismatch,
        ));
    }
    let binding = confirm_reconnect(
        &pending.pending_binding,
        confirmed_host,
        confirmed_epoch,
        confirmed_fence,
    )?;

    let receipt_digest = compute_drain_receipt_digest(pending, &binding);

    Ok(DrainGuestReconnectReceipt {
        plan_id: pending.plan_id,
        source_host: pending.source_host.clone(),
        destination_host: binding.host_label.clone(),
        guest_id: binding.guest_id.clone(),
        previous_epoch: pending.previous_epoch,
        previous_placement_fence: pending.previous_placement_fence,
        previous_epoch_receipt: pending.previous_epoch_receipt.clone(),
        new_epoch: binding.epoch,
        new_placement_fence: binding.placement_fence,
        new_epoch_receipt: binding.epoch_receipt.clone(),
        handoff_token: pending.handoff_token.clone(),
        binding,
        receipt_digest,
    })
}

/// Lock an in-flight drain guest evacuation into `ReconnectPhase::Uncertain` when the destination
/// transport reply is lost, failing closed until operator reconciliation.
pub fn halt_drain_guest_evacuation_uncertain(
    pending: &PendingDrainReconnect,
    cause: &str,
) -> Result<GuestSessionBinding, DrainReconnectError> {
    mark_reconnect_uncertain(&pending.pending_binding, cause).map_err(DrainReconnectError::from)
}

/// Gate an incoming guest frame against the active `(epoch, host_label)` binding, fencing off
/// frames from retired source hosts or stale epochs.
pub fn fence_guest_frame(
    binding: &GuestSessionBinding,
    frame_epoch: u64,
    frame_host: &str,
) -> Result<(), DrainReconnectError> {
    fence_frame(binding, frame_epoch, frame_host).map_err(DrainReconnectError::from)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&lhs, &rhs) in left.iter().zip(right.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

fn compute_drain_receipt_digest(
    pending: &PendingDrainReconnect,
    binding: &GuestSessionBinding,
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.drain-guest-reconnect-receipt.v1\0");
    hasher.update(pending.plan_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(pending.source_host.as_bytes());
    hasher.update(b"\0");
    hasher.update(binding.host_label.as_bytes());
    hasher.update(b"\0");
    hasher.update(binding.guest_id.as_bytes());
    hasher.update(&pending.previous_epoch.to_le_bytes());
    hasher.update(&pending.previous_placement_fence.to_le_bytes());
    hasher.update(&binding.epoch.to_le_bytes());
    hasher.update(&binding.placement_fence.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(pending.previous_epoch_receipt.as_bytes());
    hasher.update(b"\0");
    hasher.update(binding.epoch_receipt.as_bytes());
    hasher.update(b"\0");
    hasher.update(pending.handoff_token.as_bytes());
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}
