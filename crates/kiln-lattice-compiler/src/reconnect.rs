//! Thin SDLC wrapper around `lattice_core::guest_reconnect`.

use kiln_domain::{Blake3Hex64, HostDrainPlan};
pub use lattice_core::guest_reconnect::{
    GUEST_RECONNECT_SCHEMA, GuestSessionBinding, ReconnectPhase, ReconnectRefusal,
    ReconnectRequest, admit_initial_binding, begin_reconnect, compute_handoff_token,
    confirm_reconnect, fence_frame, mark_reconnect_uncertain, verify_handoff_token,
};

use crate::{bail_if, dto, err_enum, h_put, mk};

dto! {
    pub struct PendingDrainReconnect {
        pub plan_id: Blake3Hex64, pub source_host: String, pub previous_epoch: u64,
        pub previous_placement_fence: u64, pub previous_epoch_receipt: String,
        pub request: ReconnectRequest, pub handoff_token: String, pub pending_binding: GuestSessionBinding,
    }
    pub struct DrainGuestReconnectReceipt {
        pub plan_id: Blake3Hex64, pub source_host: String, pub destination_host: String, pub guest_id: String,
        pub previous_epoch: u64, pub previous_placement_fence: u64, pub previous_epoch_receipt: String,
        pub new_epoch: u64, pub new_placement_fence: u64, pub new_epoch_receipt: String,
        pub handoff_token: String, pub binding: GuestSessionBinding, pub receipt_digest: Blake3Hex64,
    }
}

err_enum! {
    pub enum DrainReconnectError {
        #[error("guest `{guest_id}` is not listed in host drain plan `{plan_id}`")] GuestNotInDrainPlan { guest_id: String, plan_id: Blake3Hex64 },
        #[error("binding host `{binding_host}` does not match drain source host `{plan_host}`")] SourceHostMismatch { binding_host: String, plan_host: String },
        #[error("epoch overflow advancing past {current_epoch}")] EpochOverflow { current_epoch: u64 },
        #[error("guest reconnect refused by Lattice core: {0:?}")] Refused(ReconnectRefusal),
    }
}
impl From<ReconnectRefusal> for DrainReconnectError {
    fn from(v: ReconnectRefusal) -> Self {
        Self::Refused(v)
    }
}

pub fn checkpoint_digest_wire(digest: &Blake3Hex64) -> String {
    format!("blake3:{}", digest.to_hex())
}

pub fn admit_guest_binding(
    session_id: &str,
    attempt_id: &str,
    guest_id: &str,
    host_label: &str,
    placement_fence: u64,
) -> Result<GuestSessionBinding, DrainReconnectError> {
    Ok(admit_initial_binding(
        session_id,
        attempt_id,
        guest_id,
        host_label,
        placement_fence,
    )?)
}

pub fn begin_drain_guest_evacuation(
    plan: &HostDrainPlan,
    cur: &GuestSessionBinding,
    next_placement_fence: u64,
    checkpoint_digest: &Blake3Hex64,
) -> Result<PendingDrainReconnect, DrainReconnectError> {
    bail_if! { !plan.movable_guest_ids.iter().any(|id| id == &cur.guest_id), mk! { DrainReconnectError::GuestNotInDrainPlan { guest_id: cur.guest_id.clone(), plan_id: plan.plan_id } } };
    bail_if! { cur.host_label != plan.host, mk! { DrainReconnectError::SourceHostMismatch { binding_host: cur.host_label.clone(), plan_host: plan.host.clone() } } };
    let target_epoch = cur
        .epoch
        .checked_add(1)
        .ok_or(DrainReconnectError::EpochOverflow {
            current_epoch: cur.epoch,
        })?;
    let request = mk! { ReconnectRequest {
        session_id: cur.session_id.clone(), attempt_id: cur.attempt_id.clone(), guest_id: cur.guest_id.clone(),
        destination_host: plan.destination_host.clone(), target_epoch, placement_fence: next_placement_fence,
        checkpoint_digest: checkpoint_digest_wire(checkpoint_digest),
    } };
    let handoff_token = compute_handoff_token(cur, &request);
    let pending_binding = begin_reconnect(cur, &request)?;
    Ok(mk! { PendingDrainReconnect {
        plan_id: plan.plan_id, source_host: plan.host.clone(), previous_epoch: cur.epoch,
        previous_placement_fence: cur.placement_fence, previous_epoch_receipt: cur.epoch_receipt.clone(),
        request, handoff_token, pending_binding,
    } })
}

pub fn confirm_drain_guest_evacuation(
    p: &PendingDrainReconnect,
    confirmed_host: &str,
    confirmed_epoch: u64,
    confirmed_fence: u64,
    presented_handoff_token: &str,
) -> Result<DrainGuestReconnectReceipt, DrainReconnectError> {
    bail_if! { !constant_time_eq(p.handoff_token.as_bytes(), presented_handoff_token.as_bytes()), DrainReconnectError::Refused(ReconnectRefusal::HandoffTokenMismatch) };
    let b = confirm_reconnect(
        &p.pending_binding,
        confirmed_host,
        confirmed_epoch,
        confirmed_fence,
    )?;
    let receipt_digest = compute_drain_receipt_digest(p, &b);
    Ok(mk! { DrainGuestReconnectReceipt {
        plan_id: p.plan_id, source_host: p.source_host.clone(), destination_host: b.host_label.clone(),
        guest_id: b.guest_id.clone(), previous_epoch: p.previous_epoch, previous_placement_fence: p.previous_placement_fence,
        previous_epoch_receipt: p.previous_epoch_receipt.clone(), new_epoch: b.epoch,
        new_placement_fence: b.placement_fence, new_epoch_receipt: b.epoch_receipt.clone(),
        handoff_token: p.handoff_token.clone(), binding: b, receipt_digest,
    } })
}

pub fn halt_drain_guest_evacuation_uncertain(
    pending: &PendingDrainReconnect,
    cause: &str,
) -> Result<GuestSessionBinding, DrainReconnectError> {
    Ok(mark_reconnect_uncertain(&pending.pending_binding, cause)?)
}
pub fn fence_guest_frame(
    binding: &GuestSessionBinding,
    frame_epoch: u64,
    frame_host: &str,
) -> Result<(), DrainReconnectError> {
    Ok(fence_frame(binding, frame_epoch, frame_host)?)
}
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .fold(0_u8, |acc, (&a, &b)| acc | (a ^ b))
            == 0
}
fn compute_drain_receipt_digest(p: &PendingDrainReconnect, b: &GuestSessionBinding) -> Blake3Hex64 {
    let hdr = [
        p.plan_id.as_bytes(),
        p.source_host.as_bytes(),
        b.host_label.as_bytes(),
        b.guest_id.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.drain-guest-reconnect-receipt.v1\0", &hdr);
    h_put! { h, &p.previous_epoch.to_le_bytes(), &p.previous_placement_fence.to_le_bytes(), &b.epoch.to_le_bytes(), &b.placement_fence.to_le_bytes(), b"\0" };
    crate::b3_sep(
        &mut h,
        b"\0",
        &[
            p.previous_epoch_receipt.as_bytes(),
            b.epoch_receipt.as_bytes(),
            p.handoff_token.as_bytes(),
        ],
    );
    crate::b3_done(&h)
}
