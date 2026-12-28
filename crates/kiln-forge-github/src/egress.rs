//! Pure single-writer GitHub commit-status and check-run JSON egress projections.

use bounded_http_core::CanonicalUrl;
use kiln_domain::MergeGateVerdict;
use serde::{Deserialize, Serialize};

use crate::error::GithubForgeError;
use crate::ingress::{screen_untrusted_text, validate_commit_sha};

/// Maximum description length accepted by the GitHub commit status API.
pub const MAX_COMMIT_STATUS_DESCRIPTION_CHARS: usize = 140;

/// GitHub commit-status state projected from a [`MergeGateVerdict`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubCommitState {
    /// Gate evaluation is queued or in progress.
    Pending,
    /// Merge gate admitted the change.
    Success,
    /// Merge gate rejected the change.
    Failure,
    /// Gate evaluation encountered an unrecoverable error.
    Error,
}

/// Outbound GitHub commit-status DTO (`POST /repos/{owner}/{repo}/statuses/{sha}`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCommitStatusEgress {
    /// Projected commit state (`success` or `failure`).
    pub state: GithubCommitState,
    /// Single-writer status context (e.g., `kiln2/merge-gate`).
    pub context: String,
    /// Bounded, secret-screened human summary (<= 140 chars).
    pub description: String,
    /// Optional canonical HTTPS URL for build/gate details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}

/// GitHub check-run execution status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubCheckRunStatus {
    /// Gate evaluation is complete.
    Completed,
}

/// GitHub check-run conclusion projected from a [`MergeGateVerdict`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubCheckRunConclusion {
    /// Merge gate admitted the change.
    Success,
    /// Merge gate rejected the change.
    Failure,
    /// Gate evaluation was cancelled.
    Cancelled,
    /// Gate evaluation produced a neutral observation.
    Neutral,
}

/// Structured output section of a GitHub check-run payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCheckRunOutput {
    /// Concise verdict headline.
    pub title: String,
    /// Structured verdict summary including canonical `gate_digest`.
    pub summary: String,
    /// Detailed fail-closed denial reasons or admission confirmation.
    pub text: String,
}

/// Outbound GitHub check-run DTO (`POST /repos/{owner}/{repo}/check-runs`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubCheckRunEgress {
    /// Single-writer check-run name (e.g., `kiln2-merge-gate`).
    pub name: String,
    /// Validated Git commit SHA targeted by this check run.
    pub head_sha: String,
    /// Lifecycle status (always `completed` for finalized verdicts).
    pub status: GithubCheckRunStatus,
    /// Conclusion derived strictly from `MergeGateVerdict::admitted`.
    pub conclusion: GithubCheckRunConclusion,
    /// Content-addressed `b3:<64-hex>` gate digest for idempotent single-writer tracking.
    pub external_id: String,
    /// Secret-screened check-run output payload.
    pub output: GithubCheckRunOutput,
}

fn validate_label(field: &'static str, value: &str) -> Result<(), GithubForgeError> {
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
    screen_untrusted_text(field, value)
}

fn validate_verdict_hygiene(verdict: &MergeGateVerdict) -> Result<(), GithubForgeError> {
    validate_label("verdict.change_id", &verdict.change_id)?;
    for reason in &verdict.reasons {
        if reason
            .chars()
            .any(kiln_domain::capabilities::is_control_or_nul)
        {
            return Err(GithubForgeError::InvalidField {
                field: "verdict.reasons",
                reason: "contains forbidden control or NUL characters",
            });
        }
        screen_untrusted_text("verdict.reasons", reason)?;
    }
    Ok(())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars && max_chars >= 3 {
        let prefix: String = text.chars().take(max_chars.saturating_sub(3)).collect();
        out = format!("{prefix}...");
    }
    out
}

/// Project an authoritative [`MergeGateVerdict`] into an outbound GitHub commit-status DTO.
pub fn project_commit_status(
    verdict: &MergeGateVerdict,
    context: &str,
    target_url: Option<&str>,
) -> Result<GithubCommitStatusEgress, GithubForgeError> {
    validate_label("context", context)?;
    validate_verdict_hygiene(verdict)?;

    let canonical_target = match target_url {
        Some(raw) => {
            screen_untrusted_text("target_url", raw)?;
            let parsed =
                CanonicalUrl::parse_https(raw).map_err(GithubForgeError::InvalidEndpointUrl)?;
            Some(parsed.as_str().to_string())
        }
        None => None,
    };

    let (state, raw_description) = if verdict.admitted {
        (
            GithubCommitState::Success,
            format!(
                "Admitted {} ({})",
                verdict.change_id,
                verdict.gate_digest.to_wire()
            ),
        )
    } else {
        let first_reason = verdict
            .reasons
            .first()
            .map_or("merge gate rejected change", String::as_str);
        (
            GithubCommitState::Failure,
            format!("Rejected {}: {first_reason}", verdict.change_id),
        )
    };

    Ok(GithubCommitStatusEgress {
        state,
        context: context.to_string(),
        description: truncate_chars(&raw_description, MAX_COMMIT_STATUS_DESCRIPTION_CHARS),
        target_url: canonical_target,
    })
}

/// Render an authoritative [`MergeGateVerdict`] directly into a GitHub commit-status JSON payload.
pub fn render_commit_status_json(
    verdict: &MergeGateVerdict,
    context: &str,
    target_url: Option<&str>,
) -> Result<String, GithubForgeError> {
    let dto = project_commit_status(verdict, context, target_url)?;
    serde_json::to_string(&dto).map_err(|err| GithubForgeError::EgressSerialization {
        message: err.to_string(),
    })
}

/// Project an authoritative [`MergeGateVerdict`] into an outbound GitHub check-run DTO.
pub fn project_check_run(
    verdict: &MergeGateVerdict,
    check_name: &str,
    head_sha: &str,
) -> Result<GithubCheckRunEgress, GithubForgeError> {
    validate_label("check_name", check_name)?;
    validate_commit_sha("head_sha", head_sha)?;
    validate_verdict_hygiene(verdict)?;

    let wire_digest = verdict.gate_digest.to_wire();
    let (conclusion, title, text) = if verdict.admitted {
        (
            GithubCheckRunConclusion::Success,
            format!("Merge gate admitted {}", verdict.change_id),
            "All Vein, Octet, Kamacite, and Ban 5 invariants passed.".to_string(),
        )
    } else {
        let bullet_list = if verdict.reasons.is_empty() {
            "- Merge gate denied admission".to_string()
        } else {
            verdict
                .reasons
                .iter()
                .map(|reason| format!("- {reason}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        (
            GithubCheckRunConclusion::Failure,
            format!("Merge gate rejected {}", verdict.change_id),
            bullet_list,
        )
    };

    let summary = format!(
        "change_id={} admitted={} gate_digest={wire_digest}",
        verdict.change_id, verdict.admitted
    );

    Ok(GithubCheckRunEgress {
        name: check_name.to_string(),
        head_sha: head_sha.to_string(),
        status: GithubCheckRunStatus::Completed,
        conclusion,
        external_id: wire_digest,
        output: GithubCheckRunOutput {
            title,
            summary,
            text,
        },
    })
}

/// Render an authoritative [`MergeGateVerdict`] directly into a GitHub check-run JSON payload.
pub fn render_check_run_json(
    verdict: &MergeGateVerdict,
    check_name: &str,
    head_sha: &str,
) -> Result<String, GithubForgeError> {
    let dto = project_check_run(verdict, check_name, head_sha)?;
    serde_json::to_string(&dto).map_err(|err| GithubForgeError::EgressSerialization {
        message: err.to_string(),
    })
}
