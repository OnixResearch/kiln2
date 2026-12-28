//! Consume-once GitHub webhook delivery replay guard backed by `replay-ledger-core`.

use kiln_domain::{ConsumeOnceReplayLedger, ReplayGuardError};
use replay_ledger_core::{QuarantineReason, ReplayReceipt, ReplayStateClass};

use crate::error::GithubForgeError;
use crate::ingress::{GithubIngressEvent, GithubWebhookRequest, ingest_webhook};

/// Pure consume-once GitHub webhook delivery replay guard backed by `replay-ledger-core`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GithubWebhookReplayGuard {
    ledger: ConsumeOnceReplayLedger,
    last_receipt: Option<ReplayReceipt>,
}

impl GithubWebhookReplayGuard {
    /// Create a fresh, open webhook delivery replay guard.
    pub const fn new() -> Self {
        Self {
            ledger: ConsumeOnceReplayLedger::new(),
            last_receipt: None,
        }
    }

    /// Return the number of unique deliveries admitted so far.
    pub fn consumed_count(&self) -> usize {
        self.ledger.len()
    }

    /// Return `true` when no webhook deliveries have been admitted.
    pub fn is_empty(&self) -> bool {
        self.ledger.is_empty()
    }

    /// Return the most recent `replay-ledger-core` [`ReplayReceipt`] recorded by this guard.
    pub const fn last_receipt(&self) -> Option<ReplayReceipt> {
        self.last_receipt
    }

    /// Quarantine the underlying replay ledger so all subsequent deliveries fail closed.
    pub fn quarantine(&mut self, reason: QuarantineReason) {
        self.ledger.quarantine(reason);
    }

    /// Enforce consume-once admission for one `X-GitHub-Delivery` identifier and body.
    pub fn admit_delivery(
        &mut self,
        event_name: &str,
        delivery_id: &str,
        body: &[u8],
    ) -> Result<ReplayReceipt, GithubForgeError> {
        let receipt = self
            .ledger
            .consume_webhook_delivery(event_name, delivery_id, body)
            .map_err(|reason| GithubForgeError::ReplayRejected {
                delivery_id: delivery_id.to_string(),
                reason,
            })?;
        if receipt.state != ReplayStateClass::Committed {
            return Err(GithubForgeError::ReplayRejected {
                delivery_id: delivery_id.to_string(),
                reason: ReplayGuardError::UncertainState,
            });
        }
        self.last_receipt = Some(receipt);
        Ok(receipt)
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
