//! Bounded HTTP webhook ingress validation and pure GitHub JSON translation.

use bounded_http_core::{
    AddressPolicy, CanonicalRequest, CanonicalUrl, DeadlineProfile, DestinationProfile,
    HostPattern, HttpMethod, IdempotencyIdentity, OperationId, PublicHeader, RedirectProfile,
    RequestDraft, RequestProfiles, ResourceLimits, RetryProfile, TlsProfile, TlsVersion, admit_url,
};
use kiln_domain::{Blake3Hex64, MergeTrainEntry};
use serde::{Deserialize, Serialize};

use crate::error::GithubForgeError;
use crate::signature::verify_webhook_signature;

/// Default maximum admitted webhook body size (1 MiB).
pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: u64 = 1_048_576;

const DEFAULT_PRIORITY_READY_PR: u8 = 100;
const DEFAULT_PRIORITY_DRAFT_PR: u8 = 10;
const DEFAULT_PRIORITY_CHECK_SUITE_SUCCESS: u8 = 80;
const DEFAULT_PRIORITY_CHECK_SUITE_OTHER: u8 = 50;

/// Raw HTTP webhook request envelope supplied by a transport adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GithubWebhookRequest {
    /// Canonical HTTPS endpoint URL receiving the webhook.
    pub endpoint_url: String,
    /// Raw HTTP header `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw HTTP body bytes.
    pub body: Vec<u8>,
}

/// Admitted webhook request after `bounded-http-core` policy and framing validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedWebhookRequest {
    canonical_request: CanonicalRequest,
    event_name: String,
    delivery_id: IdempotencyIdentity,
    signature_256: String,
}

impl ValidatedWebhookRequest {
    /// Returns the admitted `bounded-http-core` [`CanonicalRequest`].
    pub const fn canonical_request(&self) -> &CanonicalRequest {
        &self.canonical_request
    }

    /// Returns the `X-GitHub-Event` name.
    pub fn event_name(&self) -> &str {
        self.event_name.as_str()
    }

    /// Returns the validated `X-GitHub-Delivery` idempotency identity.
    pub const fn delivery_id(&self) -> &IdempotencyIdentity {
        &self.delivery_id
    }

    /// Returns the `X-Hub-Signature-256` header value.
    pub fn signature_256(&self) -> &str {
        self.signature_256.as_str()
    }
}

/// Supported GitHub webhook event families translated into merge-train candidates.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubEventKind {
    /// `pull_request` webhook event.
    PullRequest,
    /// `check_suite` webhook event.
    CheckSuite,
}

impl GithubEventKind {
    /// Canonical wire spelling for deterministic hashing and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PullRequest => "pull_request",
            Self::CheckSuite => "check_suite",
        }
    }
}

/// Normalized, secret-screened GitHub ingress event and projected [`MergeTrainEntry`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubIngressEvent {
    /// Unique `X-GitHub-Delivery` identifier.
    pub delivery_id: String,
    /// Translated event kind.
    pub event_kind: GithubEventKind,
    /// GitHub event action (e.g., `opened`, `synchronize`, `completed`).
    pub action: String,
    /// Canonical `owner/repo` full name.
    pub repo: String,
    /// Validated Git commit SHA (40 or 64 lowercase hex characters).
    pub commit_sha: String,
    /// Associated pull-request number when present.
    pub pr_number: Option<u64>,
    /// Associated check-suite identifier when present.
    pub check_suite_id: Option<u64>,
    /// Optional check-suite conclusion (e.g., `success`, `failure`).
    pub conclusion: Option<String>,
    /// Projected domain merge-train candidate.
    pub merge_train_entry: MergeTrainEntry,
    /// Deterministic BLAKE3 receipt of the admitted request when validated via `bounded-http-core`.
    pub request_identity_hex: Option<String>,
    /// Deterministic BLAKE3 digest of this normalized ingress event.
    pub event_digest: Blake3Hex64,
}

/// Screen an untrusted text value against `secret-screen-core` without echoing the secret.
pub fn screen_untrusted_text(field: &'static str, value: &str) -> Result<(), GithubForgeError> {
    if secret_screen_core::is_secret_value(value) {
        return Err(GithubForgeError::SecretScreenViolation { field });
    }
    for token in value.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '=' | ':' | ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
            )
    }) {
        if token.is_empty() {
            continue;
        }
        let trimmed = token.trim_end_matches(['.', '!', '?']);
        if secret_screen_core::is_secret_value(token)
            || (!trimmed.is_empty() && secret_screen_core::is_secret_value(trimmed))
        {
            return Err(GithubForgeError::SecretScreenViolation { field });
        }
    }
    Ok(())
}

fn has_forbidden_body_control_byte(body: &[u8]) -> bool {
    body.iter()
        .any(|&byte| matches!(byte, 0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F))
}

fn validate_non_control_text(field: &'static str, value: &str) -> Result<(), GithubForgeError> {
    if value.trim().is_empty() {
        return Err(GithubForgeError::InvalidField {
            field,
            reason: "must not be empty",
        });
    }
    if value
        .chars()
        .any(kiln_domain::capabilities::is_control_or_nul)
    {
        return Err(GithubForgeError::InvalidField {
            field,
            reason: "contains forbidden control or NUL characters",
        });
    }
    Ok(())
}

fn validate_optional_text(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), GithubForgeError> {
    if let Some(text) = value {
        if text
            .chars()
            .any(kiln_domain::capabilities::is_control_or_nul)
        {
            return Err(GithubForgeError::InvalidField {
                field,
                reason: "contains forbidden control or NUL characters",
            });
        }
        screen_untrusted_text(field, text)?;
    }
    Ok(())
}

fn validate_repo_full_name(repo: &str) -> Result<(), GithubForgeError> {
    validate_non_control_text("repository.full_name", repo)?;
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(GithubForgeError::InvalidField {
            field: "repository.full_name",
            reason: "must match owner/repo",
        });
    };
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || owner == "."
        || owner == ".."
        || name == "."
        || name == ".."
    {
        return Err(GithubForgeError::InvalidField {
            field: "repository.full_name",
            reason: "contains empty or traversal segments",
        });
    }
    let valid_segment = |seg: &str| {
        seg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_segment(owner) || !valid_segment(name) {
        return Err(GithubForgeError::InvalidField {
            field: "repository.full_name",
            reason: "contains disallowed repository name characters",
        });
    }
    screen_untrusted_text("repository.full_name", repo)
}

pub(crate) fn validate_commit_sha(field: &'static str, sha: &str) -> Result<(), GithubForgeError> {
    let valid_len = sha.len() == 40 || sha.len() == 64;
    if !valid_len || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(GithubForgeError::InvalidField {
            field,
            reason: "must be 40 or 64 lowercase hexadecimal characters",
        });
    }
    Ok(())
}

fn build_ingress_profiles(
    url: &CanonicalUrl,
    max_body_bytes: u64,
) -> Result<RequestProfiles, GithubForgeError> {
    let host_pattern =
        HostPattern::exact(url.host()).map_err(GithubForgeError::InvalidHttpProfile)?;
    let destination = DestinationProfile::new(
        "kiln2-github-webhook-ingress",
        vec![host_pattern],
        vec![url.port()],
        AddressPolicy::public_only(),
    )
    .map_err(GithubForgeError::InvalidHttpProfile)?;

    let tls = TlsProfile::new("kiln2-github-tls13", TlsVersion::Tls13)
        .map_err(GithubForgeError::InvalidHttpProfile)?;

    let resources = ResourceLimits {
        request_body_bytes: max_body_bytes,
        wire_response_bytes: 65_536,
        decoded_response_bytes: 65_536,
        retained_prefix_bytes: 4_096,
        header_bytes: 32_768,
        header_count: 64,
        chunk_bytes: 16_384,
        decompression_ratio: 4,
        resolver_candidates: 8,
        connections: 4,
    }
    .validate()
    .map_err(GithubForgeError::InvalidHttpProfile)?;

    let deadlines = DeadlineProfile {
        resolve_ms: 2_000,
        connect_ms: 3_000,
        tls_ms: 3_000,
        first_byte_ms: 5_000,
        idle_ms: 5_000,
        body_ms: 10_000,
        total_ms: 15_000,
    }
    .validate()
    .map_err(GithubForgeError::InvalidHttpProfile)?;

    let redirect = RedirectProfile::deny()
        .validate()
        .map_err(GithubForgeError::InvalidHttpProfile)?;

    let retry = RetryProfile {
        max_attempts: 1,
        delay_ms: 0,
    }
    .validate()
    .map_err(GithubForgeError::InvalidHttpProfile)?;

    Ok(RequestProfiles {
        destination,
        tls,
        redirect,
        deadlines,
        retry,
        resources,
    })
}

fn is_json_content_type(value: &str) -> bool {
    let media_type = value.split(';').next().unwrap_or(value).trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Validate a raw GitHub webhook HTTP request via `bounded-http-core`.
///
/// Rejects oversized bodies, invalid URLs, duplicate or malformed headers, sensitive headers
/// placed in public metadata, ASCII control characters in headers or body, and missing required
/// GitHub delivery/event/signature headers.
pub fn validate_webhook_request(
    request: &GithubWebhookRequest,
    max_body_bytes: u64,
) -> Result<ValidatedWebhookRequest, GithubForgeError> {
    if has_forbidden_body_control_byte(&request.body) {
        return Err(GithubForgeError::ControlCharactersInBody);
    }

    let url = CanonicalUrl::parse_https(&request.endpoint_url)
        .map_err(GithubForgeError::InvalidEndpointUrl)?;
    let profiles = build_ingress_profiles(&url, max_body_bytes)?;
    admit_url(&url, &profiles.destination).map_err(GithubForgeError::DestinationRejected)?;

    let mut public_headers = Vec::with_capacity(request.headers.len());
    for (name, value) in &request.headers {
        let header = PublicHeader::new(name, value).map_err(GithubForgeError::InvalidHeader)?;
        public_headers.push(header);
    }

    let mut event_name: Option<String> = None;
    let mut delivery_raw: Option<String> = None;
    let mut signature_256: Option<String> = None;

    for header in &public_headers {
        match header.name().as_str() {
            "x-github-event" => event_name = Some(header.value().to_string()),
            "x-github-delivery" => delivery_raw = Some(header.value().to_string()),
            "x-hub-signature-256" => signature_256 = Some(header.value().to_string()),
            "content-type" if !is_json_content_type(header.value()) => {
                return Err(GithubForgeError::UnsupportedContentType);
            }
            _ => {}
        }
    }

    let event_name = event_name.ok_or(GithubForgeError::MissingRequiredHeader {
        header: "x-github-event",
    })?;
    let delivery_raw = delivery_raw.ok_or(GithubForgeError::MissingRequiredHeader {
        header: "x-github-delivery",
    })?;
    let signature_256 = signature_256.ok_or(GithubForgeError::MissingRequiredHeader {
        header: "x-hub-signature-256",
    })?;

    let operation = OperationId::new(&format!("github.webhook.{event_name}")).map_err(|error| {
        GithubForgeError::InvalidHttpIdentifier {
            field: "x-github-event",
            error,
        }
    })?;
    let delivery_id = IdempotencyIdentity::new(&delivery_raw).map_err(|error| {
        GithubForgeError::InvalidHttpIdentifier {
            field: "x-github-delivery",
            error,
        }
    })?;

    let canonical_request = CanonicalRequest::admit(RequestDraft {
        method: HttpMethod::Post,
        url,
        public_headers,
        secret_headers: Vec::new(),
        body: request.body.clone(),
        operation,
        idempotency: Some(delivery_id.clone()),
        profiles,
    })
    .map_err(GithubForgeError::RequestRejected)?;

    Ok(ValidatedWebhookRequest {
        canonical_request,
        event_name,
        delivery_id,
        signature_256,
    })
}

#[derive(Deserialize)]
struct GithubRepoWire {
    full_name: String,
}

#[derive(Deserialize)]
struct GithubUserWire {
    login: String,
}

#[derive(Deserialize)]
struct GithubGitRefWire {
    sha: String,
    #[serde(rename = "ref")]
    ref_name: String,
}

#[derive(Deserialize)]
struct GithubPullRequestBodyWire {
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    head: GithubGitRefWire,
    base: GithubGitRefWire,
    user: GithubUserWire,
}

#[derive(Deserialize)]
struct PullRequestWebhookWire {
    action: String,
    number: u64,
    repository: GithubRepoWire,
    pull_request: GithubPullRequestBodyWire,
}

#[derive(Deserialize)]
struct CheckSuitePrRefWire {
    number: u64,
}

#[derive(Deserialize)]
struct CheckSuiteBodyWire {
    id: u64,
    head_sha: String,
    #[serde(default)]
    head_branch: Option<String>,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    pull_requests: Vec<CheckSuitePrRefWire>,
}

#[derive(Deserialize)]
struct CheckSuiteWebhookWire {
    action: String,
    repository: GithubRepoWire,
    check_suite: CheckSuiteBodyWire,
}

fn derive_commit_head_digest(repo: &str, commit_sha: &str) -> Blake3Hex64 {
    let mut buf = Vec::with_capacity(
        b"kiln2.forge.github.commit.v1\0".len() + repo.len() + 1 + commit_sha.len(),
    );
    buf.extend_from_slice(b"kiln2.forge.github.commit.v1\0");
    buf.extend_from_slice(repo.as_bytes());
    buf.push(0);
    buf.extend_from_slice(commit_sha.as_bytes());
    Blake3Hex64::hash_bytes(&buf)
}

struct EventDigestInput<'a> {
    delivery_id: &'a str,
    event_kind: GithubEventKind,
    action: &'a str,
    repo: &'a str,
    commit_sha: &'a str,
    pr_number: Option<u64>,
    check_suite_id: Option<u64>,
    conclusion: Option<&'a str>,
    head_digest: Blake3Hex64,
}

fn derive_event_digest(input: &EventDigestInput<'_>) -> Blake3Hex64 {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"kiln2.forge.github.ingress.v1\0");
    buf.extend_from_slice(input.delivery_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(input.event_kind.as_str().as_bytes());
    buf.push(0);
    buf.extend_from_slice(input.action.as_bytes());
    buf.push(0);
    buf.extend_from_slice(input.repo.as_bytes());
    buf.push(0);
    buf.extend_from_slice(input.commit_sha.as_bytes());
    buf.push(0);
    if let Some(pr) = input.pr_number {
        buf.extend_from_slice(&pr.to_le_bytes());
    }
    buf.push(0);
    if let Some(cs) = input.check_suite_id {
        buf.extend_from_slice(&cs.to_le_bytes());
    }
    buf.push(0);
    if let Some(conclusion) = input.conclusion {
        buf.extend_from_slice(conclusion.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(input.head_digest.as_bytes());
    Blake3Hex64::hash_bytes(&buf)
}

fn translate_pull_request(
    delivery_id: &str,
    payload: &[u8],
    request_identity_hex: Option<String>,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let wire: PullRequestWebhookWire =
        serde_json::from_slice(payload).map_err(|err| GithubForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;

    if wire.number == 0 {
        return Err(GithubForgeError::InvalidField {
            field: "number",
            reason: "pull request number must be non-zero",
        });
    }
    validate_non_control_text("action", &wire.action)?;
    screen_untrusted_text("action", &wire.action)?;
    validate_repo_full_name(&wire.repository.full_name)?;
    validate_commit_sha("pull_request.head.sha", &wire.pull_request.head.sha)?;
    validate_non_control_text("pull_request.title", &wire.pull_request.title)?;
    screen_untrusted_text("pull_request.title", &wire.pull_request.title)?;
    validate_optional_text("pull_request.body", wire.pull_request.body.as_deref())?;
    validate_non_control_text("pull_request.head.ref", &wire.pull_request.head.ref_name)?;
    screen_untrusted_text("pull_request.head.ref", &wire.pull_request.head.ref_name)?;
    validate_non_control_text("pull_request.base.ref", &wire.pull_request.base.ref_name)?;
    screen_untrusted_text("pull_request.base.ref", &wire.pull_request.base.ref_name)?;
    validate_non_control_text("pull_request.user.login", &wire.pull_request.user.login)?;
    screen_untrusted_text("pull_request.user.login", &wire.pull_request.user.login)?;

    let head_digest =
        derive_commit_head_digest(&wire.repository.full_name, &wire.pull_request.head.sha);
    let priority = if wire.pull_request.draft {
        DEFAULT_PRIORITY_DRAFT_PR
    } else {
        DEFAULT_PRIORITY_READY_PR
    };
    let merge_train_entry = MergeTrainEntry {
        change_id: format!("gh:{}#pr-{}", wire.repository.full_name, wire.number),
        repo: wire.repository.full_name.clone(),
        head_digest,
        priority,
    };

    let event_digest = derive_event_digest(&EventDigestInput {
        delivery_id,
        event_kind: GithubEventKind::PullRequest,
        action: &wire.action,
        repo: &wire.repository.full_name,
        commit_sha: &wire.pull_request.head.sha,
        pr_number: Some(wire.number),
        check_suite_id: None,
        conclusion: None,
        head_digest,
    });

    Ok(GithubIngressEvent {
        delivery_id: delivery_id.to_string(),
        event_kind: GithubEventKind::PullRequest,
        action: wire.action,
        repo: wire.repository.full_name,
        commit_sha: wire.pull_request.head.sha,
        pr_number: Some(wire.number),
        check_suite_id: None,
        conclusion: None,
        merge_train_entry,
        request_identity_hex,
        event_digest,
    })
}

fn translate_check_suite(
    delivery_id: &str,
    payload: &[u8],
    request_identity_hex: Option<String>,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let wire: CheckSuiteWebhookWire =
        serde_json::from_slice(payload).map_err(|err| GithubForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;

    if wire.check_suite.id == 0 {
        return Err(GithubForgeError::InvalidField {
            field: "check_suite.id",
            reason: "check suite id must be non-zero",
        });
    }
    validate_non_control_text("action", &wire.action)?;
    screen_untrusted_text("action", &wire.action)?;
    validate_repo_full_name(&wire.repository.full_name)?;
    validate_commit_sha("check_suite.head_sha", &wire.check_suite.head_sha)?;
    validate_non_control_text("check_suite.status", &wire.check_suite.status)?;
    screen_untrusted_text("check_suite.status", &wire.check_suite.status)?;
    validate_optional_text(
        "check_suite.head_branch",
        wire.check_suite.head_branch.as_deref(),
    )?;
    validate_optional_text(
        "check_suite.conclusion",
        wire.check_suite.conclusion.as_deref(),
    )?;

    let pr_number = wire.check_suite.pull_requests.first().map(|pr| pr.number);
    let head_digest =
        derive_commit_head_digest(&wire.repository.full_name, &wire.check_suite.head_sha);
    let change_id = match pr_number {
        Some(number) if number > 0 => {
            format!("gh:{}#pr-{number}", wire.repository.full_name)
        }
        _ => format!(
            "gh:{}#cs-{}",
            wire.repository.full_name, wire.check_suite.id
        ),
    };
    let priority = if wire.check_suite.conclusion.as_deref() == Some("success") {
        DEFAULT_PRIORITY_CHECK_SUITE_SUCCESS
    } else {
        DEFAULT_PRIORITY_CHECK_SUITE_OTHER
    };

    let merge_train_entry = MergeTrainEntry {
        change_id,
        repo: wire.repository.full_name.clone(),
        head_digest,
        priority,
    };

    let event_digest = derive_event_digest(&EventDigestInput {
        delivery_id,
        event_kind: GithubEventKind::CheckSuite,
        action: &wire.action,
        repo: &wire.repository.full_name,
        commit_sha: &wire.check_suite.head_sha,
        pr_number,
        check_suite_id: Some(wire.check_suite.id),
        conclusion: wire.check_suite.conclusion.as_deref(),
        head_digest,
    });

    Ok(GithubIngressEvent {
        delivery_id: delivery_id.to_string(),
        event_kind: GithubEventKind::CheckSuite,
        action: wire.action,
        repo: wire.repository.full_name,
        commit_sha: wire.check_suite.head_sha,
        pr_number,
        check_suite_id: Some(wire.check_suite.id),
        conclusion: wire.check_suite.conclusion,
        merge_train_entry,
        request_identity_hex,
        event_digest,
    })
}

/// Purely translate a verified GitHub `pull_request` or `check_suite` JSON payload into a
/// [`GithubIngressEvent`] and [`MergeTrainEntry`].
pub fn translate_webhook_payload(
    event_name: &str,
    delivery_id: &str,
    payload: &[u8],
) -> Result<GithubIngressEvent, GithubForgeError> {
    if has_forbidden_body_control_byte(payload) {
        return Err(GithubForgeError::ControlCharactersInBody);
    }
    validate_non_control_text("delivery_id", delivery_id)?;
    screen_untrusted_text("delivery_id", delivery_id)?;

    match event_name {
        "pull_request" => translate_pull_request(delivery_id, payload, None),
        "check_suite" => translate_check_suite(delivery_id, payload, None),
        other => Err(GithubForgeError::UnsupportedEvent {
            event: other.to_string(),
        }),
    }
}

/// End-to-end pure webhook ingress pipeline:
/// 1. Validates HTTP framing, bounds, headers, and URL via `bounded-http-core`.
/// 2. Verifies `X-Hub-Signature-256` in constant time with HMAC-SHA256.
/// 3. Screens untrusted fields via `secret-screen-core` and translates JSON into [`GithubIngressEvent`].
pub fn ingest_webhook(
    request: &GithubWebhookRequest,
    webhook_secret: &[u8],
    max_body_bytes: u64,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let validated = validate_webhook_request(request, max_body_bytes)?;
    verify_webhook_signature(
        webhook_secret,
        validated.canonical_request().body(),
        validated.signature_256(),
    )?;

    let delivery_id = validated.delivery_id().as_str();
    screen_untrusted_text("delivery_id", delivery_id)?;
    let request_identity_hex = Some(validated.canonical_request().identity().to_hex());

    match validated.event_name() {
        "pull_request" => translate_pull_request(
            delivery_id,
            validated.canonical_request().body(),
            request_identity_hex,
        ),
        "check_suite" => translate_check_suite(
            delivery_id,
            validated.canonical_request().body(),
            request_identity_hex,
        ),
        other => Err(GithubForgeError::UnsupportedEvent {
            event: other.to_string(),
        }),
    }
}
