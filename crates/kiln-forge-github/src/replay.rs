//! Consume-once GitHub webhook delivery replay guard backed by `replay-ledger-core`.

use kiln_domain::ReplayNamespace;
use replay_ledger_core::ReplayReceipt;

use crate::error::GithubForgeError;
use crate::ingress::{GithubIngressEvent, GithubWebhookRequest, ingest_webhook};

kiln_domain::define_scoped_replay_guard!(
    /// Pure consume-once GitHub webhook delivery replay guard backed by `replay-ledger-core`.
    pub struct GithubWebhookReplayGuard(GithubReplayDomain, ReplayNamespace::GithubWebhookDelivery);
);

impl GithubWebhookReplayGuard {
    /// Enforce consume-once admission for one `X-GitHub-Delivery` identifier and body.
    pub fn admit_delivery(
        &mut self,
        event_name: &str,
        delivery_id: &str,
        body: &[u8],
    ) -> Result<ReplayReceipt, GithubForgeError> {
        self.0
            .record(
                "github",
                "webhook-ingress",
                event_name,
                delivery_id,
                body,
                1,
            )
            .map_err(|reason| GithubForgeError::ReplayRejected {
                delivery_id: delivery_id.to_string(),
                reason,
            })
    }
}

/// End-to-end consume-once GitHub webhook ingress pipeline:
/// 1. Validates HTTP framing, bounds, headers, and URL via `bounded-http-core`.
/// 2. Verifies `X-Hub-Signature-256` in constant time with HMAC-SHA256.
/// 3. Screens untrusted fields via `secret-screen-core` and translates JSON into [`GithubIngressEvent`].
/// 4. Enforces consume-once `X-GitHub-Delivery` admission via `replay-ledger-core`, failing closed
///    with [`GithubForgeError::ReplayRejected`] on duplicate or conflicting deliveries.
pub fn ingest_webhook_once(
    guard: &mut GithubWebhookReplayGuard,
    request: &GithubWebhookRequest,
    webhook_secret: &[u8],
    max_body_bytes: u64,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let event = ingest_webhook(request, webhook_secret, max_body_bytes)?;
    guard.admit_delivery(event.event_kind.as_str(), &event.delivery_id, &request.body)?;
    Ok(event)
}
