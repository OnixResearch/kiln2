#![forbid(unsafe_code)]

//! Thin, stateless single-writer Radicle forge translator with receipt-gated non-shell `rad` egress.

pub mod error;
pub mod ingress;
pub mod publication;
pub mod replay;

#[cfg(test)]
mod tests;

pub use error::RadicleForgeError;
pub use ingress::{
    CobRecord, MAX_COB_PAYLOAD_BYTES, MAX_RADICLE_PAYLOAD_BYTES, RadicleCobEvent, RadicleEventKind,
    RadicleEventPayload, RadicleIngressEvent, RadiclePatchEvent, VcsCommit, VcsDigest,
    VcsModelError, VcsStateError, VcsTree, VirtualWorkspaceLease, screen_untrusted_text,
    translate_radicle_event, translate_radicle_json, validate_git_oid, validate_radicle_cob_record,
    validate_ref_name,
};
pub use publication::{
    AuthorizedPublicationReceipt, BoundedLoopbackRadiclePublicationTransport,
    OperatorAuthorityAttestation, OperatorPublicationGuard, PublicationAuthorization,
    RADICLE_CLI_BINARY, RadicleEgressCommandPlan, RadicleMutationCommand,
    RadiclePublicationTransport, authorize_publication, build_authorized_radicle_egress_plan,
    dispatch_authorized_publication, validate_radicle_workspace_publication,
};
pub use replay::{
    BoundedLoopbackRadicleStream, RadicleEventReplayGuard, RadicleStreamTransport,
    ingest_radicle_frame_once, ingest_radicle_stream_once, translate_radicle_event_once,
    translate_radicle_json_once,
};
