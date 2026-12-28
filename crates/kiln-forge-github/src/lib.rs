#![forbid(unsafe_code)]

//! Thin, stateless single-writer GitHub forge translator for `OnixResearch/kiln2`.
//!
//! Performs zero network I/O, zero local database persistence, and zero OS-specific syscalls.
//! Responsibilities:
//! - [`signature`]: Constant-time HMAC-SHA256 `X-Hub-Signature-256` (`sha256=<64-hex>`) verification.
//! - [`ingress`]: `bounded-http-core` webhook framing/bounds validation and pure JSON translation
//!   into [`kiln_domain::MergeTrainEntry`] + [`GithubIngressEvent`], with `secret-screen-core`
//!   hygiene on all untrusted fields.
//! - [`replay`]: Consume-once webhook delivery replay guard backed by `replay-ledger-core`.
//! - [`egress`]: Pure single-writer projection of [`kiln_domain::MergeGateVerdict`] into outbound
//!   GitHub commit-status and check-run JSON DTOs.

pub mod egress;
pub mod error;
pub mod ingress;
pub mod replay;
pub mod signature;

#[cfg(test)]
mod tests;

pub use egress::{
    GithubCheckRunConclusion, GithubCheckRunEgress, GithubCheckRunOutput, GithubCheckRunStatus,
    GithubCommitState, GithubCommitStatusEgress, MAX_COMMIT_STATUS_DESCRIPTION_CHARS,
    project_check_run, project_commit_status, render_check_run_json, render_commit_status_json,
};
pub use error::GithubForgeError;
pub use ingress::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, GitRevision, GithubEventKind, GithubIngressEvent,
    GithubWebhookRequest, ValidatedWebhookRequest, ingest_webhook, screen_untrusted_text,
    translate_webhook_payload, validate_webhook_request,
};
pub use replay::{GithubWebhookReplayGuard, ingest_webhook_once};
pub use signature::{
    SHA256_HEX_LEN, SIGNATURE_PREFIX, compute_webhook_signature, verify_webhook_signature,
};
