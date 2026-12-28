//! Typed fail-closed errors for the single-writer GitHub forge translator.

use bounded_http_core::{
    DestinationError, HeaderError, ProfileError, RequestError, UrlError, ValueError,
};
use thiserror::Error;

/// Fail-closed error surface for GitHub webhook validation, ingress translation, and egress projection.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum GithubForgeError {
    /// Webhook HMAC secret must be non-empty.
    #[error("webhook HMAC secret must not be empty")]
    EmptyWebhookSecret,
    /// `X-Hub-Signature-256` header did not match `sha256=<64-lowercase-hex>`.
    #[error("malformed X-Hub-Signature-256 header; expected sha256=<64-lowercase-hex>")]
    MalformedSignature,
    /// Constant-time HMAC-SHA256 verification failed.
    #[error("webhook HMAC-SHA256 signature verification failed")]
    InvalidSignature,
    /// Webhook endpoint URL failed `bounded-http-core` HTTPS canonicalization.
    #[error("invalid webhook endpoint URL: {0:?}")]
    InvalidEndpointUrl(UrlError),
    /// Destination admission failed in `bounded-http-core`.
    #[error("webhook destination admission rejected: {0:?}")]
    DestinationRejected(DestinationError),
    /// Bounded HTTP profile validation failed.
    #[error("invalid bounded HTTP profile: {0:?}")]
    InvalidHttpProfile(ProfileError),
    /// One or more HTTP headers failed `bounded-http-core` validation (invalid name, control chars, sensitive header, or oversized value).
    #[error("invalid HTTP header: {0:?}")]
    InvalidHeader(HeaderError),
    /// Bounded HTTP scalar identity (`OperationId` or `IdempotencyIdentity`) failed validation.
    #[error("invalid bounded HTTP identifier for {field}: {error:?}")]
    InvalidHttpIdentifier {
        field: &'static str,
        error: ValueError,
    },
    /// Request admission failed in `bounded-http-core` (e.g., oversized body or duplicate header).
    #[error("bounded HTTP request rejected: {0:?}")]
    RequestRejected(RequestError),
    /// Required webhook header was absent.
    #[error("missing required webhook header '{header}'")]
    MissingRequiredHeader { header: &'static str },
    /// Content-Type header was not `application/json`.
    #[error("unsupported webhook content-type; expected application/json")]
    UnsupportedContentType,
    /// Raw webhook body contained forbidden ASCII control characters (such as NUL).
    #[error("webhook body contains forbidden ASCII control characters")]
    ControlCharactersInBody,
    /// Webhook event type is not handled by this single-writer translator.
    #[error("unsupported GitHub webhook event '{event}'")]
    UnsupportedEvent { event: String },
    /// Webhook JSON payload could not be parsed.
    #[error("malformed GitHub webhook JSON payload: {message}")]
    InvalidJsonPayload { message: String },
    /// One of the translated webhook or egress fields failed domain validation.
    #[error("invalid field '{field}': {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    /// Untrusted field tripped `secret-screen-core` hygiene screening (value intentionally omitted).
    #[error("secret-screen hygiene violation in field '{field}'")]
    SecretScreenViolation { field: &'static str },
    /// Duplicate or conflicting webhook delivery ID was rejected by `replay-ledger-core`.
    #[error("webhook delivery '{delivery_id}' rejected by replay guard: {reason}")]
    ReplayRejected {
        delivery_id: String,
        reason: kiln_domain::ReplayGuardError,
    },
    /// Outbound egress JSON serialization failed.
    #[error("failed to serialize GitHub egress JSON: {message}")]
    EgressSerialization { message: String },
}
