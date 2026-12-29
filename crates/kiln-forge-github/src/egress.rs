//! Pure single-writer GitHub commit-status/check-run projections and bounded-HTTP egress binding.

use bounded_http_core::{
    AddressPolicy, CanonicalRequest, CanonicalUrl, DestinationError, PublicHeader, RedirectProfile,
    SecretHeaderSlot, TlsVersion, admit_url,
};
use kiln_domain::MergeGateVerdict;
use serde::{Deserialize, Serialize};

use crate::error::GithubForgeError;
use crate::ingress::{
    admit_post_request, check_public_host, screen_untrusted_text, validate_commit_sha,
    validate_repo_full_name, validate_text,
};

pub const MAX_COMMIT_STATUS_DESCRIPTION_CHARS: usize = 140;
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub const DEFAULT_GITHUB_API_HOST: &str = "api.github.com";
pub const DEFAULT_GITHUB_CREDENTIAL_SLOT: &str = "kiln2.github.bearer";
pub const DEFAULT_MAX_EGRESS_BODY_BYTES: u64 = 262_144;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubCommitState {
    Pending,
    Success,
    Failure,
    Error,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCommitStatusEgress {
    pub state: GithubCommitState,
    pub context: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubCheckRunStatus {
    Completed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubCheckRunConclusion {
    Success,
    Failure,
    Cancelled,
    Neutral,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCheckRunOutput {
    pub title: String,
    pub summary: String,
    pub text: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCheckRunEgress {
    pub name: String,
    pub head_sha: String,
    pub status: GithubCheckRunStatus,
    pub conclusion: GithubCheckRunConclusion,
    pub external_id: String,
    pub output: GithubCheckRunOutput,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GithubEgressTarget {
    pub api_base_url: String,
    pub allowed_hosts: Vec<String>,
    pub repo: String,
    pub credential_slot: String,
    pub extra_public_headers: Vec<(String, String)>,
}
impl GithubEgressTarget {
    pub fn github_com(repo: impl Into<String>, credential_slot: impl Into<String>) -> Self {
        Self {
            api_base_url: DEFAULT_GITHUB_API_BASE_URL.into(),
            allowed_hosts: vec![DEFAULT_GITHUB_API_HOST.into()],
            repo: repo.into(),
            credential_slot: credential_slot.into(),
            extra_public_headers: Vec::new(),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GithubEgressResponse {
    pub status: u16,
    pub request_identity_hex: String,
    pub idempotency_key: Option<String>,
}
pub trait GithubTransportAdapter {
    fn execute_egress(
        &mut self,
        request: &CanonicalRequest,
    ) -> Result<GithubEgressResponse, GithubForgeError>;
}
#[derive(Clone, Debug, Default)]
pub struct BoundedLoopbackGithubTransport {
    status: Option<u16>,
    dispatched: Vec<CanonicalRequest>,
}
impl BoundedLoopbackGithubTransport {
    pub const fn new(status: u16) -> Self {
        Self {
            status: Some(status),
            dispatched: Vec::new(),
        }
    }
    pub fn dispatched(&self) -> &[CanonicalRequest] {
        &self.dispatched
    }
}
impl GithubTransportAdapter for BoundedLoopbackGithubTransport {
    fn execute_egress(
        &mut self,
        req: &CanonicalRequest,
    ) -> Result<GithubEgressResponse, GithubForgeError> {
        let p = req.profiles();
        check_public_host(req.url().host())?;
        admit_url(req.url(), &p.destination)?;
        let has_auth = req
            .secret_headers()
            .iter()
            .any(|h| h.name().as_str() == "authorization");
        if p.tls.minimum_version() != TlsVersion::Tls13
            || p.destination.address_policy() != AddressPolicy::public_only()
            || p.redirect != RedirectProfile::deny()
            || !has_auth
            || req.idempotency().is_none()
        {
            return Err(GithubForgeError::TransportRejected {
                reason: "egress request violated bounded-http security policy",
            });
        }
        self.dispatched.push(req.clone());
        Ok(GithubEgressResponse {
            status: self.status.unwrap_or(201),
            request_identity_hex: req.identity().to_hex(),
            idempotency_key: req.idempotency().map(|id| id.as_str().to_string()),
        })
    }
}
#[derive(Clone, Debug)]
pub struct GithubEgressClient<T> {
    target: GithubEgressTarget,
    transport: T,
}
impl<T: GithubTransportAdapter> GithubEgressClient<T> {
    pub const fn new(target: GithubEgressTarget, transport: T) -> Self {
        Self { target, transport }
    }
    pub const fn transport(&self) -> &T {
        &self.transport
    }
    pub fn publish_commit_status(
        &mut self,
        verdict: &MergeGateVerdict,
        head_sha: &str,
        context: &str,
        target_url: Option<&str>,
    ) -> Result<GithubEgressResponse, GithubForgeError> {
        let req =
            build_commit_status_request(&self.target, verdict, head_sha, context, target_url)?;
        self.transport.execute_egress(&req)
    }
    pub fn publish_check_run(
        &mut self,
        verdict: &MergeGateVerdict,
        check_name: &str,
        head_sha: &str,
    ) -> Result<GithubEgressResponse, GithubForgeError> {
        let req = build_check_run_request(&self.target, verdict, check_name, head_sha)?;
        self.transport.execute_egress(&req)
    }
}
fn validate_verdict_hygiene(v: &MergeGateVerdict) -> Result<(), GithubForgeError> {
    validate_text("verdict.change_id", &v.change_id, false)?;
    for r in &v.reasons {
        validate_text("verdict.reasons", r, true)?;
    }
    Ok(())
}
fn serialize_egress_json<T: Serialize>(dto: &T) -> Result<String, GithubForgeError> {
    serde_json::to_string(dto).map_err(|e| GithubForgeError::EgressSerialization {
        message: e.to_string(),
    })
}
pub fn project_commit_status(
    verdict: &MergeGateVerdict,
    context: &str,
    target_url: Option<&str>,
) -> Result<GithubCommitStatusEgress, GithubForgeError> {
    validate_text("context", context, false)?;
    validate_verdict_hygiene(verdict)?;
    let target_url = match target_url {
        Some(raw) => {
            screen_untrusted_text("target_url", raw)?;
            Some(CanonicalUrl::parse_https(raw)?.as_str().to_string())
        }
        None => None,
    };
    let (id, wire) = (&verdict.change_id, verdict.gate_digest.to_wire());
    let (state, raw) = if verdict.admitted {
        (
            GithubCommitState::Success,
            format!("Admitted {id} ({wire})"),
        )
    } else {
        let r = verdict
            .reasons
            .first()
            .map_or("merge gate rejected change", String::as_str);
        (GithubCommitState::Failure, format!("Rejected {id}: {r}"))
    };
    let max = MAX_COMMIT_STATUS_DESCRIPTION_CHARS;
    let description = if raw.chars().count() > max {
        format!("{}...", raw.chars().take(max - 3).collect::<String>())
    } else {
        raw
    };
    Ok(GithubCommitStatusEgress {
        state,
        context: context.to_string(),
        description,
        target_url,
    })
}
pub fn render_commit_status_json(
    verdict: &MergeGateVerdict,
    context: &str,
    target_url: Option<&str>,
) -> Result<String, GithubForgeError> {
    serialize_egress_json(&project_commit_status(verdict, context, target_url)?)
}
pub fn project_check_run(
    verdict: &MergeGateVerdict,
    check_name: &str,
    head_sha: &str,
) -> Result<GithubCheckRunEgress, GithubForgeError> {
    validate_text("check_name", check_name, false)?;
    validate_commit_sha("head_sha", head_sha)?;
    validate_verdict_hygiene(verdict)?;
    let (id, wire) = (&verdict.change_id, verdict.gate_digest.to_wire());
    let (conclusion, title, text) = if verdict.admitted {
        (
            GithubCheckRunConclusion::Success,
            format!("Merge gate admitted {id}"),
            "All Vein, Octet, Kamacite, and Ban 5 invariants passed.".to_string(),
        )
    } else {
        let text = if verdict.reasons.is_empty() {
            "- Merge gate denied admission".to_string()
        } else {
            verdict
                .reasons
                .iter()
                .map(|r| format!("- {r}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        (
            GithubCheckRunConclusion::Failure,
            format!("Merge gate rejected {id}"),
            text,
        )
    };
    let summary = format!(
        "change_id={id} admitted={} gate_digest={wire}",
        verdict.admitted
    );
    Ok(GithubCheckRunEgress {
        name: check_name.to_string(),
        head_sha: head_sha.to_string(),
        status: GithubCheckRunStatus::Completed,
        conclusion,
        external_id: wire,
        output: GithubCheckRunOutput {
            title,
            summary,
            text,
        },
    })
}
pub fn render_check_run_json(
    verdict: &MergeGateVerdict,
    check_name: &str,
    head_sha: &str,
) -> Result<String, GithubForgeError> {
    serialize_egress_json(&project_check_run(verdict, check_name, head_sha)?)
}
fn build_egress_request(
    target: &GithubEgressTarget,
    api_path: &str,
    op_name: &str,
    verdict: &MergeGateVerdict,
    body_json: String,
) -> Result<CanonicalRequest, GithubForgeError> {
    validate_repo_full_name(&target.repo)?;
    validate_text("credential_slot", &target.credential_slot, false)?;
    if target.allowed_hosts.is_empty() {
        return Err(DestinationError::HostDenied.into());
    }
    let mut pub_hdrs = Vec::with_capacity(4 + target.extra_public_headers.len());
    for (n, v) in [
        ("accept", "application/vnd.github+json"),
        ("content-type", "application/json"),
        ("x-github-api-version", "2022-11-28"),
        ("user-agent", "kiln2-forge-github"),
    ] {
        pub_hdrs.push(PublicHeader::new(n, v)?);
    }
    for (n, v) in &target.extra_public_headers {
        let h = PublicHeader::new(n, v)?;
        screen_untrusted_text("headers", h.value())?;
        pub_hdrs.push(h);
    }
    let url = format!("{}{api_path}", target.api_base_url.trim_end_matches('/'));
    let gate_wire = verdict.gate_digest.to_wire();
    let auth = vec![SecretHeaderSlot::new(
        "authorization",
        &target.credential_slot,
    )?];
    let dest = (
        "kiln2-github-api-egress",
        target.allowed_hosts.as_slice(),
        Some(443),
        DEFAULT_MAX_EGRESS_BODY_BYTES,
    );
    Ok(admit_post_request(
        &url,
        dest,
        ("operation", op_name),
        ("verdict.gate_digest", &gate_wire),
        (pub_hdrs, auth),
        body_json.into_bytes(),
    )?
    .0)
}
pub fn build_commit_status_request(
    target: &GithubEgressTarget,
    verdict: &MergeGateVerdict,
    head_sha: &str,
    context: &str,
    target_url: Option<&str>,
) -> Result<CanonicalRequest, GithubForgeError> {
    validate_commit_sha("head_sha", head_sha)?;
    let body = render_commit_status_json(verdict, context, target_url)?;
    let path = format!("/repos/{}/statuses/{head_sha}", target.repo);
    build_egress_request(target, &path, "github.egress.commit_status", verdict, body)
}
pub fn build_check_run_request(
    target: &GithubEgressTarget,
    verdict: &MergeGateVerdict,
    check_name: &str,
    head_sha: &str,
) -> Result<CanonicalRequest, GithubForgeError> {
    let body = render_check_run_json(verdict, check_name, head_sha)?;
    let path = format!("/repos/{}/check-runs", target.repo);
    build_egress_request(target, &path, "github.egress.check_run", verdict, body)
}
