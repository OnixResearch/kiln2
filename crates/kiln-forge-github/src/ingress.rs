//! Bounded HTTP webhook ingress validation and pure GitHub JSON translation backed by `molten_vcs_core`.

use std::net::IpAddr;

use bounded_http_core::{
    AddressClass, AddressPolicy, CanonicalRequest, CanonicalUrl, DeadlineProfile, DestinationError,
    DestinationProfile, HostPattern, HttpMethod, IdempotencyIdentity, OperationId, ProfileError,
    PublicHeader, RedirectProfile, RequestDraft, RequestProfiles, ResourceLimits, RetryProfile,
    SecretHeaderSlot, TlsProfile, TlsVersion, admit_url, classify_address,
};
use kiln_domain::{Blake3Hex64, MergeTrainEntry};
pub use molten_vcs_core::{
    VcsCommit, VcsDigest, VcsModelError, VcsTree, validate_git_oid, validate_ref_name,
    validate_repo_name,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::error::GithubForgeError;
use crate::signature::verify_webhook_signature;

pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: u64 = 1_048_576;

macro_rules! gh_dto {
    ($($vis:vis struct $n:ident { $($(#[$m:meta])* $fv:vis $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        $vis struct $n { $($(#[$m])* $fv $f: $t,)* }
    )*};
}
macro_rules! wire {
    ($($n:ident { $($(#[$m:meta])* $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Deserialize)] struct $n { $($(#[$m])* $f: $t,)* }
    )*};
}
macro_rules! mk {
    ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } };
}
pub(crate) use {gh_dto, mk};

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
        check_github_oid(field, &raw)?;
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
gh_dto! {
    pub struct GithubIngressEvent {
        pub delivery_id: String, pub event_kind: GithubEventKind, pub action: String, pub repo: String,
        pub commit_sha: GitRevision, pub pr_number: Option<u64>, pub check_suite_id: Option<u64>,
        pub conclusion: Option<String>, pub merge_train_entry: MergeTrainEntry,
        pub request_identity_hex: Option<String>, pub event_digest: Blake3Hex64,
    }
}
wire! {
    RepoWire { full_name: String }
    UserWire { login: String }
    RefWire { sha: String, #[serde(rename = "ref")] ref_name: String }
    PrBodyWire { title: String, #[serde(default)] body: Option<String>, #[serde(default)] draft: bool, head: RefWire, base: RefWire, user: UserWire }
    PrWebhookWire { action: String, number: u64, repository: RepoWire, pull_request: PrBodyWire }
    CsPrRefWire { number: u64 }
    CsBodyWire { id: u64, head_sha: String, #[serde(default)] head_branch: Option<String>, status: String, #[serde(default)] conclusion: Option<String>, #[serde(default)] pull_requests: Vec<CsPrRefWire> }
    CsWebhookWire { action: String, repository: RepoWire, check_suite: CsBodyWire }
}

pub fn screen_untrusted_text(field: &'static str, value: &str) -> Result<(), GithubForgeError> {
    (!kiln_domain::contains_secret_token(value))
        .then_some(())
        .ok_or(GithubForgeError::SecretScreenViolation { field })
}
pub(crate) fn check_github_text(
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
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub(crate) fn check_github_oid(field: &'static str, sha: &str) -> Result<(), GithubForgeError> {
    validate_git_oid(sha).map_err(|_| {
        mk! { GithubForgeError::InvalidField { field, reason: "must be 40 or 64 lowercase hexadecimal characters" } }
    })
}
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub(crate) fn validate_repo_full_name(repo: &str) -> Result<(), GithubForgeError> {
    screen_untrusted_text("repository.full_name", repo)?;
    let Some((_, name)) = repo.split_once('/') else {
        return Err(
            mk! { GithubForgeError::InvalidField { field: "repository.full_name", reason: "must match owner/repo" } },
        );
    };
    if name.contains('/') || validate_repo_name(repo).is_err() {
        return Err(
            mk! { GithubForgeError::InvalidField { field: "repository.full_name", reason: "contains disallowed repository name characters" } },
        );
    }
    Ok(())
}
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub(crate) fn check_github_ref(field: &'static str, raw: &str) -> Result<(), GithubForgeError> {
    check_github_text(field, raw, false)?;
    let canon = if raw.starts_with("refs/") {
        raw.to_string()
    } else {
        format!("refs/heads/{raw}")
    };
    validate_ref_name(&canon).map_err(|_| {
        mk! { GithubForgeError::InvalidField { field, reason: "invalid git ref name" } }
    })
}
/// Validate GitHub commit/tree/ref VCS metadata via `molten_vcs_core` and return its canonical `VcsDigest`.
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub fn validate_github_commit_metadata(
    repo: &str,
    ref_name: &str,
    commit: &VcsCommit,
    tree: &VcsTree,
) -> Result<VcsDigest, GithubForgeError> {
    validate_repo_full_name(repo)?;
    validate_ref_name(ref_name)?;
    tree.verify()?;
    commit.verify()?;
    if commit.tree_digest != tree.digest {
        return Err(mk! { VcsModelError::TreeDigestMismatch { expected: commit.tree_digest.clone(), actual: tree.digest.clone() } }
        .into());
    }
    screen_untrusted_text("commit.author", &commit.author)?;
    screen_untrusted_text("commit.message", &commit.message)?;
    Ok(commit.commit_digest.clone())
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
    let deadlines = mk! { DeadlineProfile { resolve_ms: 2_000, connect_ms: 3_000, tls_ms: 3_000, first_byte_ms: 5_000, idle_ms: 5_000, body_ms: 10_000, total_ms: 15_000 } }
    .validate()?;
    let resources = mk! { ResourceLimits { request_body_bytes: max_body_bytes, wire_response_bytes: 65_536, decoded_response_bytes: 65_536, retained_prefix_bytes: 4_096, header_bytes: 32_768, header_count: 64, chunk_bytes: 16_384, decompression_ratio: 4, resolver_candidates: 8, connections: 4 } }
    .validate()?;
    Ok(
        mk! { RequestProfiles { destination, tls: TlsProfile::new("kiln2-github-tls13", TlsVersion::Tls13)?, redirect: RedirectProfile::deny().validate()?, deadlines, retry: mk! { RetryProfile { max_attempts: 1, delay_ms: 0 } } .validate()?, resources, } },
    )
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
    let draft = mk! { RequestDraft { method: HttpMethod::Post, url, public_headers: headers.0, secret_headers: headers.1, body, operation, idempotency: Some(idempotency.clone()), profiles } };
    Ok((CanonicalRequest::admit(draft)?, idempotency))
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
                if !v
                    .split(';')
                    .next()
                    .unwrap_or(v)
                    .trim()
                    .eq_ignore_ascii_case("application/json")
                {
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
    let (canonical_request, delivery_id) = admit_post_request(
        &request.endpoint_url,
        ("kiln2-github-webhook-ingress", &[], None, max_body_bytes),
        ("x-github-event", &format!("github.webhook.{event_name}")),
        ("x-github-delivery", &delivery_raw),
        (public_headers, Vec::new()),
        request.body.clone(),
    )?;
    Ok(
        mk! { ValidatedWebhookRequest { canonical_request, event_name, delivery_id, signature_256 } },
    )
}
fn vcs_domain_hex64(domain: &[u8], parts: &[&[u8]]) -> Blake3Hex64 {
    let d = VcsDigest::of_domain_parts(domain, parts);
    Blake3Hex64::parse(d.as_str())
        .unwrap_or_else(|_| Blake3Hex64::hash_bytes(d.as_str().as_bytes()))
}
fn make_event(
    core: (&str, GithubEventKind, String, String, GitRevision),
    meta: (Option<u64>, Option<u64>, Option<String>),
    train: (String, u8, Option<String>),
) -> GithubIngressEvent {
    let (
        (delivery_id, event_kind, action, repo, commit_sha),
        (pr_number, check_suite_id, conclusion),
        (change_id, priority, request_identity_hex),
    ) = (core, meta, train);
    let head_digest = vcs_domain_hex64(
        b"kiln2.forge.github.commit.v1\0",
        &[repo.as_bytes(), commit_sha.as_str().as_bytes()],
    );
    let (pr_b, cs_b) = (
        pr_number.map(u64::to_le_bytes),
        check_suite_id.map(u64::to_le_bytes),
    );
    let event_digest = vcs_domain_hex64(
        b"kiln2.forge.github.ingress.v1\0",
        &[
            delivery_id.as_bytes(),
            event_kind.as_str().as_bytes(),
            action.as_bytes(),
            repo.as_bytes(),
            commit_sha.as_str().as_bytes(),
            pr_b.as_ref().map_or(&[], <[u8; 8]>::as_slice),
            cs_b.as_ref().map_or(&[], <[u8; 8]>::as_slice),
            conclusion.as_deref().map_or(&[], str::as_bytes),
            head_digest.as_bytes(),
        ],
    );
    let merge_train_entry =
        mk! { MergeTrainEntry { change_id, repo: repo.clone(), head_digest, priority } };
    mk! { GithubIngressEvent { delivery_id: delivery_id.to_string(), event_kind, action, repo, commit_sha, pr_number, check_suite_id, conclusion, merge_train_entry, request_identity_hex, event_digest, } }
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
        return Err(
            mk! { GithubForgeError::InvalidField { field: "number", reason: "pull request number must be non-zero" } },
        );
    }
    validate_repo_full_name(&repo)?;
    let sha = GitRevision::new("pull_request.head.sha", pr.head.sha)?;
    check_github_oid("pull_request.base.sha", &pr.base.sha)?;
    check_github_ref("pull_request.head.ref", &pr.head.ref_name)?;
    check_github_ref("pull_request.base.ref", &pr.base.ref_name)?;
    for (f, v) in [
        ("action", w.action.as_str()),
        ("pull_request.title", pr.title.as_str()),
        ("pull_request.user.login", pr.user.login.as_str()),
    ] {
        check_github_text(f, v, false)?;
    }
    if let Some(b) = pr.body.as_deref() {
        check_github_text("pull_request.body", b, true)?;
    }
    let cid = format!("gh:{repo}#pr-{}", w.number);
    Ok(make_event(
        (
            delivery_id,
            GithubEventKind::PullRequest,
            w.action,
            repo,
            sha,
        ),
        (Some(w.number), None, None),
        (cid, if pr.draft { 10 } else { 100 }, req_id),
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
        return Err(
            mk! { GithubForgeError::InvalidField { field: "check_suite.id", reason: "check suite id must be non-zero" } },
        );
    }
    validate_repo_full_name(&repo)?;
    let sha = GitRevision::new("check_suite.head_sha", cs.head_sha)?;
    check_github_text("action", &w.action, false)?;
    check_github_text("check_suite.status", &cs.status, false)?;
    if let Some(branch) = cs.head_branch.as_deref() {
        check_github_ref("check_suite.head_branch", branch)?;
    }
    if let Some(conc) = cs.conclusion.as_deref() {
        check_github_text("check_suite.conclusion", conc, true)?;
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
    check_github_text("delivery_id", delivery_id, false)?;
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
