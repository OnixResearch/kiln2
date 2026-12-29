//! Bounded HTTP webhook ingress validation and pure GitHub JSON translation.

use std::net::IpAddr;

use bounded_http_core::{
    AddressClass, AddressPolicy, CanonicalRequest, CanonicalUrl, DeadlineProfile, DestinationError,
    DestinationProfile, HostPattern, HttpMethod, IdempotencyIdentity, OperationId, ProfileError,
    PublicHeader, RedirectProfile, RequestDraft, RequestProfiles, ResourceLimits, RetryProfile,
    SecretHeaderSlot, TlsProfile, TlsVersion, admit_url, classify_address,
};
use kiln_domain::{Blake3Hex64, MergeTrainEntry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::error::GithubForgeError;
use crate::signature::verify_webhook_signature;

pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: u64 = 1_048_576;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GithubWebhookRequest {
    pub endpoint_url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedWebhookRequest {
    canonical_request: CanonicalRequest,
    event_name: String,
    delivery_id: IdempotencyIdentity,
    signature_256: String,
}
impl ValidatedWebhookRequest {
    pub const fn canonical_request(&self) -> &CanonicalRequest {
        &self.canonical_request
    }
    pub fn event_name(&self) -> &str {
        &self.event_name
    }
    pub const fn delivery_id(&self) -> &IdempotencyIdentity {
        &self.delivery_id
    }
    pub fn signature_256(&self) -> &str {
        &self.signature_256
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubEventKind {
    PullRequest,
    CheckSuite,
}
impl GithubEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PullRequest => "pull_request",
            Self::CheckSuite => "check_suite",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GitRevision(String);
impl GitRevision {
    pub fn new(field: &'static str, raw: String) -> Result<Self, GithubForgeError> {
        validate_commit_sha(field, &raw)?;
        Ok(Self(raw))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl core::fmt::Display for GitRevision {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubIngressEvent {
    pub delivery_id: String,
    pub event_kind: GithubEventKind,
    pub action: String,
    pub repo: String,
    pub commit_sha: GitRevision,
    pub pr_number: Option<u64>,
    pub check_suite_id: Option<u64>,
    pub conclusion: Option<String>,
    pub merge_train_entry: MergeTrainEntry,
    pub request_identity_hex: Option<String>,
    pub event_digest: Blake3Hex64,
}
pub(crate) fn invalid_field<T>(
    field: &'static str,
    reason: &'static str,
) -> Result<T, GithubForgeError> {
    Err(GithubForgeError::InvalidField { field, reason })
}
pub fn screen_untrusted_text(field: &'static str, value: &str) -> Result<(), GithubForgeError> {
    if kiln_domain::contains_secret_token(value) {
        return Err(GithubForgeError::SecretScreenViolation { field });
    }
    Ok(())
}
pub(crate) fn validate_text(
    field: &'static str,
    value: &str,
    allow_empty: bool,
) -> Result<(), GithubForgeError> {
    let chk = if allow_empty {
        kiln_domain::check_text_no_control(value)
    } else {
        kiln_domain::check_non_empty_text(value)
    };
    chk.map_err(|reason| GithubForgeError::InvalidField { field, reason })?;
    screen_untrusted_text(field, value)
}
pub(crate) fn validate_repo_full_name(repo: &str) -> Result<(), GithubForgeError> {
    validate_text("repository.full_name", repo, false)?;
    let Some((owner, name)) = repo.split_once('/') else {
        return invalid_field("repository.full_name", "must match owner/repo");
    };
    let ok = |s: &str| {
        !s.is_empty()
            && !matches!(s, "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if name.contains('/') || !ok(owner) || !ok(name) {
        return invalid_field(
            "repository.full_name",
            "contains disallowed repository name characters",
        );
    }
    Ok(())
}
pub(crate) fn validate_commit_sha(field: &'static str, sha: &str) -> Result<(), GithubForgeError> {
    if !kiln_domain::is_lowercase_git_oid(sha) {
        return invalid_field(field, "must be 40 or 64 lowercase hexadecimal characters");
    }
    Ok(())
}
pub(crate) fn check_public_host(host: &str) -> Result<(), GithubForgeError> {
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return Err(DestinationError::HostDenied.into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let class = classify_address(ip);
        if class != AddressClass::Global {
            return Err(DestinationError::AddressClassDenied(class).into());
        }
    }
    Ok(())
}
fn default_profiles(
    destination: DestinationProfile,
    max_body_bytes: u64,
) -> Result<RequestProfiles, ProfileError> {
    Ok(RequestProfiles {
        destination,
        tls: TlsProfile::new("kiln2-github-tls13", TlsVersion::Tls13)?,
        redirect: RedirectProfile::deny().validate()?,
        deadlines: DeadlineProfile {
            resolve_ms: 2_000,
            connect_ms: 3_000,
            tls_ms: 3_000,
            first_byte_ms: 5_000,
            idle_ms: 5_000,
            body_ms: 10_000,
            total_ms: 15_000,
        }
        .validate()?,
        retry: RetryProfile {
            max_attempts: 1,
            delay_ms: 0,
        }
        .validate()?,
        resources: ResourceLimits {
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
        .validate()?,
    })
}
pub(crate) fn admit_post_request(
    endpoint_url: &str,
    dest_cfg: (&str, &[String], Option<u16>, u64),
    op: (&'static str, &str),
    idemp: (&'static str, &str),
    headers: (Vec<PublicHeader>, Vec<SecretHeaderSlot>),
    body: Vec<u8>,
) -> Result<(CanonicalRequest, IdempotencyIdentity), GithubForgeError> {
    let (profile_id, allowed_hosts, allowed_port, max_body_bytes) = dest_cfg;
    let url = CanonicalUrl::parse_https(endpoint_url)?;
    check_public_host(url.host())?;
    let patterns = if allowed_hosts.is_empty() {
        vec![HostPattern::exact(url.host())?]
    } else {
        allowed_hosts
            .iter()
            .map(|h| HostPattern::exact(h))
            .collect::<Result<Vec<_>, _>>()?
    };
    let dest = DestinationProfile::new(
        profile_id,
        patterns,
        vec![allowed_port.unwrap_or_else(|| url.port())],
        AddressPolicy::public_only(),
    )?;
    admit_url(&url, &dest)?;
    let profiles = default_profiles(dest, max_body_bytes)?;
    let id_err = |field| move |error| GithubForgeError::InvalidHttpIdentifier { field, error };
    let operation = OperationId::new(op.1).map_err(id_err(op.0))?;
    let idempotency = IdempotencyIdentity::new(idemp.1).map_err(id_err(idemp.0))?;
    let req = CanonicalRequest::admit(RequestDraft {
        method: HttpMethod::Post,
        url,
        public_headers: headers.0,
        secret_headers: headers.1,
        body,
        operation,
        idempotency: Some(idempotency.clone()),
        profiles,
    })?;
    Ok((req, idempotency))
}
fn parse_webhook_headers(
    raw_headers: &[(String, String)],
) -> Result<(Vec<PublicHeader>, String, String, String), GithubForgeError> {
    let mut public_headers = Vec::with_capacity(raw_headers.len());
    let (mut ev, mut deliv, mut sig) = (None, None, None);
    for (name, value) in raw_headers {
        let h = PublicHeader::new(name, value)?;
        let v = h.value();
        match h.name().as_str() {
            "x-hub-signature-256" => sig = Some(v.to_string()),
            "x-github-delivery" => {
                screen_untrusted_text("delivery_id", v)?;
                deliv = Some(v.to_string());
            }
            "x-github-event" => {
                screen_untrusted_text("headers", v)?;
                ev = Some(v.to_string());
            }
            "content-type" => {
                let mt = v.split(';').next().unwrap_or(v).trim();
                if !mt.eq_ignore_ascii_case("application/json") {
                    return Err(GithubForgeError::UnsupportedContentType);
                }
            }
            _ => screen_untrusted_text("headers", v)?,
        }
        public_headers.push(h);
    }
    let need =
        |v: Option<String>, header| v.ok_or(GithubForgeError::MissingRequiredHeader { header });
    Ok((
        public_headers,
        need(ev, "x-github-event")?,
        need(deliv, "x-github-delivery")?,
        need(sig, "x-hub-signature-256")?,
    ))
}
pub fn validate_webhook_request(
    request: &GithubWebhookRequest,
    max_body_bytes: u64,
) -> Result<ValidatedWebhookRequest, GithubForgeError> {
    if kiln_domain::has_forbidden_control_byte(&request.body) {
        return Err(GithubForgeError::ControlCharactersInBody);
    }
    let (public_headers, event_name, delivery_raw, signature_256) =
        parse_webhook_headers(&request.headers)?;
    let op_name = format!("github.webhook.{event_name}");
    let (canonical_request, delivery_id) = admit_post_request(
        &request.endpoint_url,
        ("kiln2-github-webhook-ingress", &[], None, max_body_bytes),
        ("x-github-event", &op_name),
        ("x-github-delivery", &delivery_raw),
        (public_headers, Vec::new()),
        request.body.clone(),
    )?;
    Ok(ValidatedWebhookRequest {
        canonical_request,
        event_name,
        delivery_id,
        signature_256,
    })
}
#[derive(Deserialize)]
struct RepoWire {
    full_name: String,
}
#[derive(Deserialize)]
struct UserWire {
    login: String,
}
#[derive(Deserialize)]
struct RefWire {
    sha: String,
    #[serde(rename = "ref")]
    ref_name: String,
}
#[derive(Deserialize)]
struct PrBodyWire {
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    head: RefWire,
    base: RefWire,
    user: UserWire,
}
#[derive(Deserialize)]
struct PrWebhookWire {
    action: String,
    number: u64,
    repository: RepoWire,
    pull_request: PrBodyWire,
}
#[derive(Deserialize)]
struct CsPrRefWire {
    number: u64,
}
#[derive(Deserialize)]
struct CsBodyWire {
    id: u64,
    head_sha: String,
    #[serde(default)]
    head_branch: Option<String>,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    pull_requests: Vec<CsPrRefWire>,
}
#[derive(Deserialize)]
struct CsWebhookWire {
    action: String,
    repository: RepoWire,
    check_suite: CsBodyWire,
}
fn hash_nul_fields(fields: &[&[u8]], tail: &[u8]) -> Blake3Hex64 {
    let mut buf = Vec::new();
    for f in fields {
        buf.extend_from_slice(f);
        buf.push(0);
    }
    buf.extend_from_slice(tail);
    Blake3Hex64::hash_bytes(&buf)
}
fn make_event(
    core: (&str, GithubEventKind, String, String, GitRevision),
    meta: (Option<u64>, Option<u64>, Option<String>),
    train: (String, u8, Option<String>),
) -> GithubIngressEvent {
    let (delivery_id, event_kind, action, repo, commit_sha) = core;
    let (pr_number, check_suite_id, conclusion) = meta;
    let (change_id, priority, request_identity_hex) = train;
    let head_digest = hash_nul_fields(
        &[b"kiln2.forge.github.commit.v1", repo.as_bytes()],
        commit_sha.as_str().as_bytes(),
    );
    let (pr_b, cs_b) = (
        pr_number.map(u64::to_le_bytes),
        check_suite_id.map(u64::to_le_bytes),
    );
    let event_digest = hash_nul_fields(
        &[
            b"kiln2.forge.github.ingress.v1",
            delivery_id.as_bytes(),
            event_kind.as_str().as_bytes(),
            action.as_bytes(),
            repo.as_bytes(),
            commit_sha.as_str().as_bytes(),
            pr_b.as_ref().map_or(&[], <[u8; 8]>::as_slice),
            cs_b.as_ref().map_or(&[], <[u8; 8]>::as_slice),
            conclusion.as_deref().map_or(&[], str::as_bytes),
        ],
        head_digest.as_bytes(),
    );
    let merge_train_entry = MergeTrainEntry {
        change_id,
        repo: repo.clone(),
        head_digest,
        priority,
    };
    GithubIngressEvent {
        delivery_id: delivery_id.to_string(),
        event_kind,
        action,
        repo,
        commit_sha,
        pr_number,
        check_suite_id,
        conclusion,
        merge_train_entry,
        request_identity_hex,
        event_digest,
    }
}
fn decode_json<T: DeserializeOwned>(payload: &[u8]) -> Result<T, GithubForgeError> {
    serde_json::from_slice(payload).map_err(|e| GithubForgeError::InvalidJsonPayload {
        message: e.to_string(),
    })
}
fn translate_pr(
    delivery_id: &str,
    payload: &[u8],
    req_id: Option<String>,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let w: PrWebhookWire = decode_json(payload)?;
    let (repo, pr) = (w.repository.full_name, w.pull_request);
    if w.number == 0 {
        return invalid_field("number", "pull request number must be non-zero");
    }
    validate_repo_full_name(&repo)?;
    let sha = GitRevision::new("pull_request.head.sha", pr.head.sha)?;
    for (f, v) in [
        ("action", w.action.as_str()),
        ("pull_request.title", pr.title.as_str()),
        ("pull_request.head.ref", pr.head.ref_name.as_str()),
        ("pull_request.base.ref", pr.base.ref_name.as_str()),
        ("pull_request.user.login", pr.user.login.as_str()),
    ] {
        validate_text(f, v, false)?;
    }
    if let Some(b) = pr.body.as_deref() {
        validate_text("pull_request.body", b, true)?;
    }
    let cid = format!("gh:{repo}#pr-{}", w.number);
    let prio = if pr.draft { 10 } else { 100 };
    Ok(make_event(
        (
            delivery_id,
            GithubEventKind::PullRequest,
            w.action,
            repo,
            sha,
        ),
        (Some(w.number), None, None),
        (cid, prio, req_id),
    ))
}
fn translate_cs(
    delivery_id: &str,
    payload: &[u8],
    req_id: Option<String>,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let w: CsWebhookWire = decode_json(payload)?;
    let (repo, cs) = (w.repository.full_name, w.check_suite);
    if cs.id == 0 {
        return invalid_field("check_suite.id", "check suite id must be non-zero");
    }
    validate_repo_full_name(&repo)?;
    let sha = GitRevision::new("check_suite.head_sha", cs.head_sha)?;
    validate_text("action", &w.action, false)?;
    validate_text("check_suite.status", &cs.status, false)?;
    for (f, opt) in [
        ("check_suite.head_branch", cs.head_branch.as_deref()),
        ("check_suite.conclusion", cs.conclusion.as_deref()),
    ] {
        if let Some(v) = opt {
            validate_text(f, v, true)?;
        }
    }
    let pr_num = cs.pull_requests.first().map(|pr| pr.number);
    let cid = match pr_num {
        Some(n) if n > 0 => format!("gh:{repo}#pr-{n}"),
        _ => format!("gh:{repo}#cs-{}", cs.id),
    };
    let prio = if cs.conclusion.as_deref() == Some("success") {
        80
    } else {
        50
    };
    Ok(make_event(
        (
            delivery_id,
            GithubEventKind::CheckSuite,
            w.action,
            repo,
            sha,
        ),
        (pr_num, Some(cs.id), cs.conclusion),
        (cid, prio, req_id),
    ))
}
fn dispatch_event(
    event_name: &str,
    delivery_id: &str,
    payload: &[u8],
    req_id: Option<String>,
) -> Result<GithubIngressEvent, GithubForgeError> {
    match event_name {
        "pull_request" => translate_pr(delivery_id, payload, req_id),
        "check_suite" => translate_cs(delivery_id, payload, req_id),
        other => Err(GithubForgeError::UnsupportedEvent {
            event: other.to_string(),
        }),
    }
}
pub fn translate_webhook_payload(
    event_name: &str,
    delivery_id: &str,
    payload: &[u8],
) -> Result<GithubIngressEvent, GithubForgeError> {
    if kiln_domain::has_forbidden_control_byte(payload) {
        return Err(GithubForgeError::ControlCharactersInBody);
    }
    validate_text("delivery_id", delivery_id, false)?;
    dispatch_event(event_name, delivery_id, payload, None)
}
pub fn ingest_webhook(
    request: &GithubWebhookRequest,
    webhook_secret: &[u8],
    max_body_bytes: u64,
) -> Result<GithubIngressEvent, GithubForgeError> {
    let v = validate_webhook_request(request, max_body_bytes)?;
    verify_webhook_signature(
        webhook_secret,
        v.canonical_request().body(),
        v.signature_256(),
    )?;
    dispatch_event(
        v.event_name(),
        v.delivery_id().as_str(),
        v.canonical_request().body(),
        Some(v.canonical_request().identity().to_hex()),
    )
}
