//! Typed fail-closed errors for the single-writer Radicle forge translator.

use thiserror::Error;

/// Fail-closed error surface for Radicle patch/COB ingress translation and operator publication guarding.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RadicleForgeError {
    #[error("Radicle payload size {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("Radicle payload contains forbidden ASCII control characters")]
    ControlCharactersInPayload,
    #[error("malformed Radicle event JSON payload: {message}")]
    InvalidJsonPayload { message: String },
    #[error("invalid field '{field}': {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    #[error("secret-screen hygiene violation in field '{field}'")]
    SecretScreenViolation { field: &'static str },
    #[error("Radicle mutation/publication denied: explicit_operator_authority must be true")]
    OperatorAuthorityRequired,
    #[error("Radicle mutation/publication denied: non-empty operator_attestation is required")]
    EmptyOperatorAttestation,
    #[error("Radicle event '{event_receipt}' rejected by replay guard: {reason}")]
    ReplayRejected {
        event_receipt: String,
        reason: kiln_domain::ReplayGuardError,
    },
    #[error("failed to construct canonical BLAKE3 digest")]
    DigestEncoding,
}
