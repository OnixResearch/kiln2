#![forbid(unsafe_code)]

//! Thin, stateless single-writer GitHub forge translator over `bounded-http-core`.

pub mod egress;
pub mod error;
pub mod ingress;
pub mod replay;
pub mod signature;

#[cfg(test)]
mod tests;

pub use egress::{
    BoundedLoopbackGithubTransport, DEFAULT_GITHUB_API_BASE_URL, DEFAULT_GITHUB_API_HOST,
    DEFAULT_GITHUB_CREDENTIAL_SLOT, DEFAULT_MAX_EGRESS_BODY_BYTES, GithubCheckRunConclusion,
    GithubCheckRunEgress, GithubCheckRunOutput, GithubCheckRunStatus, GithubCommitState,
    GithubCommitStatusEgress, GithubEgressClient, GithubEgressResponse, GithubEgressTarget,
    GithubTransportAdapter, MAX_COMMIT_STATUS_DESCRIPTION_CHARS, build_check_run_request,
    build_commit_status_request, project_check_run, project_commit_status, render_check_run_json,
    render_commit_status_json,
};
pub use error::GithubForgeError;
pub use ingress::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, GitRevision, GithubEventKind, GithubIngressEvent,
    GithubWebhookRequest, ValidatedWebhookRequest, VcsCommit, VcsDigest, VcsModelError, VcsTree,
    ingest_webhook, screen_untrusted_text, translate_webhook_payload, validate_git_oid,
    validate_github_commit_metadata, validate_ref_name, validate_repo_name,
    validate_webhook_request,
};
pub use replay::{GithubWebhookReplayGuard, ingest_webhook_once};
pub use signature::{
    SHA256_HEX_LEN, SIGNATURE_PREFIX, compute_webhook_signature, verify_webhook_signature,
};
