#![forbid(unsafe_code)]

//! Thin, stateless single-writer Radicle forge translator for `OnixResearch/kiln2`.
//!
//! Performs zero network I/O, zero local database persistence, and zero OS-specific syscalls.
//! Responsibilities:
//! - [`ingress`]: Pure translation of Radicle patch and COB event payloads into
//!   [`kiln_domain::MergeTrainEntry`] + deterministic BLAKE3 [`RadicleIngressEvent`] receipts,
//!   screening all untrusted text via `secret-screen-core`.
//! - [`replay`]: Consume-once Radicle event-receipt replay guard backed by `replay-ledger-core`.
//! - [`publication`]: Fail-closed [`OperatorPublicationGuard`] refusing any Radicle mutation or
//!   publication command without `explicit_operator_authority == true` and a non-empty,
//!   secret-screened operator attestation.

pub mod error;
pub mod ingress;
pub mod publication;
pub mod replay;

#[cfg(test)]
mod tests;

pub use error::RadicleForgeError;
pub use ingress::{
    MAX_RADICLE_PAYLOAD_BYTES, RadicleCobEvent, RadicleEventKind, RadicleEventPayload,
    RadicleIngressEvent, RadiclePatchEvent, screen_untrusted_text, translate_radicle_event,
    translate_radicle_json,
};
pub use publication::{
    AuthorizedPublicationReceipt, OperatorPublicationGuard, PublicationAuthorization,
    RadicleMutationCommand, authorize_publication,
};
pub use replay::{
    RadicleEventReplayGuard, translate_radicle_event_once, translate_radicle_json_once,
};
