//! Typed fail-closed errors for the single-writer GitHub forge translator.

use bounded_http_core::{
    DestinationError, HeaderError, ProfileError, RequestError, UrlError, ValueError,
};
use molten_vcs_core::VcsModelError;
use thiserror::Error;

macro_rules! gh_err {
    ($($(#[$m:meta])* $v:ident $(($($t:tt)*))? $({ $($f:tt)* })?),* $(,)?) => {
        #[derive(Clone, Debug, Eq, PartialEq, Error)]
        pub enum GithubForgeError { $($(#[$m])* $v $(($($t)*))? $({ $($f)* })?,)* }
    };
}
gh_err! {
    #[error("webhook HMAC secret must not be empty")] EmptyWebhookSecret,
    #[error("malformed X-Hub-Signature-256 header; expected sha256=<64-lowercase-hex>")] MalformedSignature,
    #[error("webhook HMAC-SHA256 signature verification failed")] InvalidSignature,
    #[error("invalid webhook endpoint URL: {0:?}")] InvalidEndpointUrl(UrlError),
    #[error("webhook destination admission rejected: {0:?}")] DestinationRejected(DestinationError),
    #[error("invalid bounded HTTP profile: {0:?}")] InvalidHttpProfile(ProfileError),
    #[error("invalid HTTP header: {0:?}")] InvalidHeader(HeaderError),
    #[error("invalid bounded HTTP identifier for {field}: {error:?}")] InvalidHttpIdentifier { field: &'static str, error: ValueError },
    #[error("bounded HTTP request rejected: {0:?}")] RequestRejected(RequestError),
    #[error("missing required webhook header '{header}'")] MissingRequiredHeader { header: &'static str },
    #[error("unsupported webhook content-type; expected application/json")] UnsupportedContentType,
    #[error("webhook body contains forbidden ASCII control characters")] ControlCharactersInBody,
    #[error("unsupported GitHub webhook event '{event}'")] UnsupportedEvent { event: String },
    #[error("malformed GitHub webhook JSON payload: {message}")] InvalidJsonPayload { message: String },
    #[error("invalid field '{field}': {reason}")] InvalidField { field: &'static str, reason: &'static str },
    #[error("molten-vcs-core validation failed: {0}")] VcsModel(#[from] VcsModelError),
    #[error("secret-screen hygiene violation in field '{field}'")] SecretScreenViolation { field: &'static str },
    #[error("webhook delivery '{delivery_id}' rejected by replay guard: {reason}")] ReplayRejected { delivery_id: String, reason: kiln_domain::ReplayGuardError },
    #[error("failed to serialize GitHub egress JSON: {message}")] EgressSerialization { message: String },
    #[error("bounded HTTP transport rejected request: {reason}")] TransportRejected { reason: &'static str },
}
macro_rules! from_http { ($($s:ty => $v:ident),+ $(,)?) => { $(impl From<$s> for GithubForgeError { fn from(e: $s) -> Self { Self::$v(e) } })+ }; }
from_http!(UrlError => InvalidEndpointUrl, DestinationError => DestinationRejected, ProfileError => InvalidHttpProfile, HeaderError => InvalidHeader, RequestError => RequestRejected);
