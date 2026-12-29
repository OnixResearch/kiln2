//! Typed fail-closed errors for the single-writer Radicle forge translator.

use molten_vcs_core::{VcsModelError, VcsStateError};
use thiserror::Error;

macro_rules! rad_err {
    ($($(#[$m:meta])* $v:ident $(($($t:tt)*))? $({ $($f:tt)* })?),* $(,)?) => {
        #[derive(Clone, Debug, Eq, PartialEq, Error)]
        pub enum RadicleForgeError { $($(#[$m])* $v $(($($t)*))? $({ $($f)* })?,)* }
    };
}
rad_err! {
    #[error("Radicle payload size {len} exceeds maximum {max} bytes")] PayloadTooLarge { len: usize, max: usize },
    #[error("Radicle payload contains forbidden ASCII control characters")] ControlCharactersInPayload,
    #[error("malformed Radicle event JSON payload: {message}")] InvalidJsonPayload { message: String },
    #[error("invalid field '{field}': {reason}")] InvalidField { field: &'static str, reason: &'static str },
    #[error("molten-vcs-core model validation failed: {0}")] VcsModel(#[from] VcsModelError),
    #[error("molten-vcs-core state validation failed: {0}")] VcsState(#[from] VcsStateError),
    #[error("secret-screen hygiene violation in field '{field}'")] SecretScreenViolation { field: &'static str },
    #[error("Radicle mutation/publication denied: explicit_operator_authority must be true")] OperatorAuthorityRequired,
    #[error("Radicle mutation/publication denied: non-empty operator_attestation is required")] EmptyOperatorAttestation,
    #[error("Radicle event '{event_receipt}' rejected by replay guard: {reason}")] ReplayRejected { event_receipt: String, reason: kiln_domain::ReplayGuardError },
    #[error("failed to construct canonical BLAKE3 digest")] DigestEncoding,
}
