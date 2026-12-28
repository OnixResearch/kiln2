//! Typed fail-closed errors for the single-writer Radicle forge translator.

use thiserror::Error;

/// Fail-closed error surface for Radicle patch/COB ingress translation and operator publication guarding.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RadicleForgeError {
    /// Raw payload exceeded the configured byte ceiling.
    #[error("Radicle payload size {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },
    /// Raw payload contained forbidden ASCII control characters (such as NUL).
    #[error("Radicle payload contains forbidden ASCII control characters")]
    ControlCharactersInPayload,
    /// JSON payload could not be parsed.
    #[error("malformed Radicle event JSON payload: {message}")]
    InvalidJsonPayload { message: String },
    /// A Radicle identifier, OID, DID, or text field failed validation.
    #[error("invalid field '{field}': {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    /// Untrusted text tripped `secret-screen-core` hygiene screening (value intentionally omitted).
    #[error("secret-screen hygiene violation in field '{field}'")]
    SecretScreenViolation { field: &'static str },
    /// Radicle mutation or publication refused because `explicit_operator_authority` was not `true`.
    #[error("Radicle mutation/publication denied: explicit_operator_authority must be true")]
    OperatorAuthorityRequired,
    /// Radicle mutation or publication refused because `operator_attestation` was empty or whitespace.
    #[error("Radicle mutation/publication denied: non-empty operator_attestation is required")]
    EmptyOperatorAttestation,
    /// Duplicate or conflicting Radicle event was rejected by `replay-ledger-core`.
    #[error("Radicle event '{event_receipt}' rejected by replay guard: {reason}")]
    ReplayRejected {
        event_receipt: String,
        reason: kiln_domain::ReplayGuardError,
    },
    /// Internal BLAKE3 digest parsing invariant failure.
    #[error("failed to construct canonical BLAKE3 digest")]
    DigestEncoding,
}
