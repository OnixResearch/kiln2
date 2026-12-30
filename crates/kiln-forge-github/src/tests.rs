use bounded_http_core::{
    AddressClass, AddressPolicy, DestinationError, HeaderError, HttpMethod, RedirectProfile,
    RequestError, TlsVersion, UrlError,
};
use kiln_domain::{Blake3Hex64, MergeGateVerdict, ReplayGuardError};
use replay_ledger_core::{QuarantineReason, ReplayStateClass};

use crate::{
    BoundedLoopbackGithubTransport, DEFAULT_GITHUB_CREDENTIAL_SLOT, DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    GitRevision, GithubCheckRunConclusion, GithubCheckRunEgress, GithubCheckRunStatus,
    GithubCommitState, GithubCommitStatusEgress, GithubEgressClient, GithubEgressTarget,
    GithubEventKind, GithubForgeError, GithubWebhookReplayGuard, GithubWebhookRequest,
    MAX_COMMIT_STATUS_DESCRIPTION_CHARS, build_check_run_request, build_commit_status_request,
    compute_webhook_signature, ingest_webhook, ingest_webhook_once, project_check_run,
    project_commit_status, render_check_run_json, render_commit_status_json,
    translate_webhook_payload, validate_webhook_request, verify_webhook_signature,
};

const TEST_WEBHOOK_URL: &str = "https://hooks.kiln.example/github/webhook";
const TEST_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn sample_secret_token() -> String {
    format!("{}{}", "ghp_", "Ab12Cd34Ef56".repeat(3))
}

fn sample_pr_payload(title: &str, body: &str, draft: bool) -> Vec<u8> {
    serde_json::json!({
        "action": "synchronize",
        "number": 42,
        "repository": {
            "full_name": "OnixResearch/kiln2"
        },
        "pull_request": {
            "title": title,
            "body": body,
            "draft": draft,
            "head": {
                "sha": TEST_SHA,
                "ref": "feat/forges"
            },
            "base": {
                "sha": "fedcba9876543210fedcba9876543210fedcba98",
                "ref": "main"
            },
            "user": {
                "login": "onix-bot"
            }
        }
    })
    .to_string()
    .into_bytes()
}

fn sample_check_suite_payload(conclusion: Option<&str>) -> Vec<u8> {
    serde_json::json!({
        "action": "completed",
        "repository": {
            "full_name": "OnixResearch/kiln2"
        },
        "check_suite": {
            "id": 9001,
            "head_sha": TEST_SHA,
            "head_branch": "feat/forges",
            "status": "completed",
            "conclusion": conclusion,
            "pull_requests": [
                { "number": 42 }
            ]
        }
    })
    .to_string()
    .into_bytes()
}

fn signed_request(
    event_name: &str,
    delivery_id: &str,
    secret: &[u8],
    body: Vec<u8>,
) -> Result<GithubWebhookRequest, GithubForgeError> {
    let sig = compute_webhook_signature(secret, &body)?;
    Ok(GithubWebhookRequest {
        endpoint_url: TEST_WEBHOOK_URL.to_string(),
        headers: vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-GitHub-Event".to_string(), event_name.to_string()),
            ("X-GitHub-Delivery".to_string(), delivery_id.to_string()),
            ("X-Hub-Signature-256".to_string(), sig),
        ],
        body,
    })
}

#[test]
fn hmac_signature_accepts_valid_and_rejects_tampered() -> Result<(), GithubForgeError> {
    let secret = b"kiln2-webhook-signing-key";
    let payload = br#"{"action":"opened"}"#;
    let valid_sig = compute_webhook_signature(secret, payload)?;
    verify_webhook_signature(secret, payload, &valid_sig)?;

    // Tampered payload byte fails verification.
    let tampered_payload = br#"{"action":"closed"}"#;
    assert_eq!(
        verify_webhook_signature(secret, tampered_payload, &valid_sig),
        Err(GithubForgeError::InvalidSignature)
    );

    // Tampered signature hex byte fails verification.
    let mut chars: Vec<char> = valid_sig.chars().collect();
    if let Some(last) = chars.last_mut() {
        *last = if *last == '0' { '1' } else { '0' };
    }
    let tampered_sig: String = chars.into_iter().collect();
    assert_eq!(
        verify_webhook_signature(secret, payload, &tampered_sig),
        Err(GithubForgeError::InvalidSignature)
    );

    // Wrong secret fails verification.
    assert_eq!(
        verify_webhook_signature(b"wrong-key", payload, &valid_sig),
        Err(GithubForgeError::InvalidSignature)
    );
    Ok(())
}

#[test]
fn hmac_signature_rejects_malformed_prefix_length_uppercase_and_empty_secret()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-key";
    let payload = b"{}";
    let valid_sig = compute_webhook_signature(secret, payload)?;

    assert_eq!(
        verify_webhook_signature(b"", payload, &valid_sig),
        Err(GithubForgeError::EmptyWebhookSecret)
    );
    assert_eq!(
        verify_webhook_signature(secret, payload, "sha1=0123456789abcdef"),
        Err(GithubForgeError::MalformedSignature)
    );
    assert_eq!(
        verify_webhook_signature(secret, payload, "sha256=deadbeef"),
        Err(GithubForgeError::MalformedSignature)
    );
    assert_eq!(
        verify_webhook_signature(secret, payload, &valid_sig.to_ascii_uppercase()),
        Err(GithubForgeError::MalformedSignature)
    );
    Ok(())
}

#[test]
fn bounded_http_rejects_oversized_body() -> Result<(), GithubForgeError> {
    let secret = b"kiln2-secret";
    let body = sample_pr_payload("Add feature", "Clean description", false);
    let req = signed_request("pull_request", "deliv-oversized", secret, body)?;

    let err = validate_webhook_request(&req, 32);
    assert_eq!(
        err,
        Err(GithubForgeError::RequestRejected(
            RequestError::BodyTooLarge
        ))
    );
    Ok(())
}

#[test]
fn bounded_http_rejects_control_chars_in_headers_and_body() -> Result<(), GithubForgeError> {
    let secret = b"kiln2-secret";
    let body = sample_pr_payload("Clean", "Clean", false);
    let mut bad_header_req = signed_request("pull_request", "deliv-1", secret, body.clone())?;
    bad_header_req.headers.push((
        "X-Custom-Note".to_string(),
        "line1\r\nInjected: yes".to_string(),
    ));
    assert_eq!(
        validate_webhook_request(&bad_header_req, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::InvalidHeader(HeaderError::InvalidValue))
    );

    let mut bad_body = body;
    bad_body.push(0x00);
    let bad_body_req = signed_request("pull_request", "deliv-2", secret, bad_body)?;
    assert_eq!(
        validate_webhook_request(&bad_body_req, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::ControlCharactersInBody)
    );
    Ok(())
}

#[test]
fn bounded_http_rejects_invalid_headers_sensitive_headers_duplicates_and_non_https()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-secret";
    let body = sample_pr_payload("Clean", "Clean", false);

    // Invalid header name
    let mut invalid_name = signed_request("pull_request", "deliv-3", secret, body.clone())?;
    invalid_name
        .headers
        .push(("Bad Header Name".to_string(), "value".to_string()));
    assert!(matches!(
        validate_webhook_request(&invalid_name, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::InvalidHeader(HeaderError::InvalidName(_)))
    ));

    // Sensitive header leaked as public metadata
    let mut sensitive = signed_request("pull_request", "deliv-4", secret, body.clone())?;
    sensitive
        .headers
        .push(("Authorization".to_string(), "Bearer leaked".to_string()));
    assert_eq!(
        validate_webhook_request(&sensitive, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::InvalidHeader(
            HeaderError::SensitivePublicHeader
        ))
    );

    // Duplicate header
    let mut duplicate = signed_request("pull_request", "deliv-5", secret, body.clone())?;
    duplicate
        .headers
        .push(("x-github-event".to_string(), "pull_request".to_string()));
    assert_eq!(
        validate_webhook_request(&duplicate, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::RequestRejected(
            RequestError::DuplicateHeader
        ))
    );

    // Non-HTTPS endpoint URL
    let mut non_https = signed_request("pull_request", "deliv-6", secret, body)?;
    non_https.endpoint_url = "http://hooks.kiln.example/github/webhook".to_string();
    assert_eq!(
        validate_webhook_request(&non_https, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::InvalidEndpointUrl(
            UrlError::UnsupportedScheme
        ))
    );
    Ok(())
}

#[test]
fn ingest_pull_request_and_check_suite_produce_deterministic_merge_train_entries()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-webhook-secret";
    let pr_body = sample_pr_payload("Harden forge ingress", "Pure translator patch", false);
    let pr_req = signed_request("pull_request", "delivery-pr-42", secret, pr_body)?;
    let pr_event = ingest_webhook(&pr_req, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES)?;

    assert_eq!(pr_event.event_kind, GithubEventKind::PullRequest);
    assert_eq!(pr_event.repo, "OnixResearch/kiln2");
    assert_eq!(pr_event.commit_sha.as_str(), TEST_SHA);
    assert_eq!(pr_event.pr_number, Some(42));
    assert_eq!(
        GitRevision::new("head_sha", "NOT-HEX".to_string()),
        Err(GithubForgeError::InvalidField {
            field: "head_sha",
            reason: "must be 40 or 64 lowercase hexadecimal characters",
        })
    );
    assert_eq!(
        pr_event.merge_train_entry.change_id,
        "gh:OnixResearch/kiln2#pr-42"
    );
    assert_eq!(pr_event.merge_train_entry.priority, 100);
    assert!(pr_event.request_identity_hex.is_some());

    let cs_body = sample_check_suite_payload(Some("success"));
    let cs_req = signed_request("check_suite", "delivery-cs-9001", secret, cs_body)?;
    let cs_event = ingest_webhook(&cs_req, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES)?;

    assert_eq!(cs_event.event_kind, GithubEventKind::CheckSuite);
    assert_eq!(cs_event.check_suite_id, Some(9001));
    assert_eq!(cs_event.pr_number, Some(42));
    assert_eq!(
        cs_event.merge_train_entry.change_id,
        "gh:OnixResearch/kiln2#pr-42"
    );
    // Same repo + same commit SHA yields identical deterministic head_digest.
    assert_eq!(
        pr_event.merge_train_entry.head_digest,
        cs_event.merge_train_entry.head_digest
    );
    assert_eq!(cs_event.merge_train_entry.priority, 80);
    Ok(())
}

#[test]
fn secret_screen_rejects_tokens_in_untrusted_webhook_fields() {
    let leaked_token = sample_secret_token();
    let title_body = sample_pr_payload(&format!("Fix with {leaked_token}"), "Clean body", false);
    let err = translate_webhook_payload("pull_request", "deliv-sec-1", &title_body);
    assert_eq!(
        err,
        Err(GithubForgeError::SecretScreenViolation {
            field: "pull_request.title"
        })
    );

    let body_leak = sample_pr_payload("Clean title", &format!("token={leaked_token}."), false);
    let err_body = translate_webhook_payload("pull_request", "deliv-sec-2", &body_leak);
    assert_eq!(
        err_body,
        Err(GithubForgeError::SecretScreenViolation {
            field: "pull_request.body"
        })
    );
}

#[test]
fn egress_projects_admitted_and_rejected_verdicts_into_status_and_check_run_json()
-> Result<(), GithubForgeError> {
    let admitted = MergeGateVerdict {
        change_id: "gh:OnixResearch/kiln2#pr-42".to_string(),
        admitted: true,
        reasons: Vec::new(),
        gate_digest: Blake3Hex64::hash_bytes(b"admitted-verdict"),
    };

    let status_json = render_commit_status_json(
        &admitted,
        "kiln2/merge-gate",
        Some("https://cockpit.kiln.example/verdicts/42"),
    )?;
    let parsed_status: GithubCommitStatusEgress =
        serde_json::from_str(&status_json).map_err(|err| GithubForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;
    assert_eq!(parsed_status.state, GithubCommitState::Success);
    assert_eq!(parsed_status.context, "kiln2/merge-gate");
    assert!(parsed_status.description.chars().count() <= MAX_COMMIT_STATUS_DESCRIPTION_CHARS);
    assert_eq!(
        parsed_status.target_url.as_deref(),
        Some("https://cockpit.kiln.example/verdicts/42")
    );

    let check_json = render_check_run_json(&admitted, "kiln2-merge-gate", TEST_SHA)?;
    let parsed_check: GithubCheckRunEgress =
        serde_json::from_str(&check_json).map_err(|err| GithubForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;
    assert_eq!(parsed_check.status, GithubCheckRunStatus::Completed);
    assert_eq!(parsed_check.conclusion, GithubCheckRunConclusion::Success);
    assert_eq!(parsed_check.external_id, admitted.gate_digest.to_wire());
    assert_eq!(parsed_check.head_sha, TEST_SHA);

    let rejected = MergeGateVerdict {
        change_id: "gh:OnixResearch/kiln2#pr-42".to_string(),
        admitted: false,
        reasons: vec![
            "octet seams scan did not pass".to_string(),
            "Ban 5: missing passing negative-DENY receipt for security-gate file claims.rs"
                .to_string(),
        ],
        gate_digest: Blake3Hex64::hash_bytes(b"rejected-verdict"),
    };

    let rej_status = project_commit_status(&rejected, "kiln2/merge-gate", None)?;
    assert_eq!(rej_status.state, GithubCommitState::Failure);
    assert!(rej_status.description.contains("octet seams scan"));

    let rej_check = project_check_run(&rejected, "kiln2-merge-gate", TEST_SHA)?;
    assert_eq!(rej_check.conclusion, GithubCheckRunConclusion::Failure);
    assert!(rej_check.output.text.contains("Ban 5"));
    Ok(())
}

#[test]
fn egress_screens_secrets_from_verdict_reasons() {
    let leaked_token = sample_secret_token();
    let tainted_verdict = MergeGateVerdict {
        change_id: "gh:OnixResearch/kiln2#pr-99".to_string(),
        admitted: false,
        reasons: vec![format!("unexpected credential {leaked_token}")],
        gate_digest: Blake3Hex64::hash_bytes(b"tainted"),
    };

    assert_eq!(
        project_commit_status(&tainted_verdict, "kiln2/merge-gate", None),
        Err(GithubForgeError::SecretScreenViolation {
            field: "verdict.reasons"
        })
    );
    assert_eq!(
        project_check_run(&tainted_verdict, "kiln2-merge-gate", TEST_SHA),
        Err(GithubForgeError::SecretScreenViolation {
            field: "verdict.reasons"
        })
    );
}

#[test]
fn ingest_rejects_bad_signature_unsupported_event_and_non_json_content_type()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-secret";
    let body = sample_pr_payload("Clean", "Clean", true);

    // Valid HTTP framing, wrong secret -> InvalidSignature
    let pr_req = signed_request("pull_request", "deliv-edge-1", secret, body.clone())?;
    assert_eq!(
        ingest_webhook(&pr_req, b"other-secret", DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::InvalidSignature)
    );

    // Draft PR has lower priority than ready PR
    let draft_event = ingest_webhook(&pr_req, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES)?;
    assert_eq!(draft_event.merge_train_entry.priority, 10);

    // Unsupported webhook event -> UnsupportedEvent
    let push_req = signed_request("push", "deliv-edge-2", secret, b"{}".to_vec())?;
    assert_eq!(
        ingest_webhook(&push_req, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::UnsupportedEvent {
            event: "push".to_string()
        })
    );

    // Non-JSON Content-Type -> UnsupportedContentType
    let mut form_req = signed_request("pull_request", "deliv-edge-3", secret, body)?;
    for (name, value) in &mut form_req.headers {
        if name.eq_ignore_ascii_case("content-type") {
            *value = "application/x-www-form-urlencoded".to_string();
        }
    }
    assert_eq!(
        validate_webhook_request(&form_req, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::UnsupportedContentType)
    );
    Ok(())
}

#[test]
fn commit_status_truncates_long_utf8_description_safely() -> Result<(), GithubForgeError> {
    let long_reason = "drift-".to_string() + &"λ".repeat(200);
    let verdict = MergeGateVerdict {
        change_id: "gh:OnixResearch/kiln2#pr-7".to_string(),
        admitted: false,
        reasons: vec![long_reason],
        gate_digest: Blake3Hex64::hash_bytes(b"utf8-long"),
    };
    let status = project_commit_status(&verdict, "kiln2/merge-gate", None)?;
    assert_eq!(
        status.description.chars().count(),
        MAX_COMMIT_STATUS_DESCRIPTION_CHARS
    );
    assert!(status.description.ends_with("..."));
    Ok(())
}

#[test]
fn ingest_webhook_once_accepts_first_and_rejects_duplicate_or_conflicting_delivery()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-replay-signing-key";
    let mut guard = GithubWebhookReplayGuard::new();
    assert!(guard.is_empty());

    let body_a = sample_pr_payload("Consume-once PR", "first delivery", false);
    let req_a = signed_request("pull_request", "deliv-once-1", secret, body_a)?;
    let event = ingest_webhook_once(&mut guard, &req_a, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES)?;
    assert_eq!(event.delivery_id, "deliv-once-1");
    assert_eq!(guard.consumed_count(), 1);
    assert_eq!(
        guard.last_receipt().map(|r| r.state),
        Some(ReplayStateClass::Committed)
    );

    // Exact duplicate delivery must fail closed.
    assert_eq!(
        ingest_webhook_once(&mut guard, &req_a, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES),
        Err(GithubForgeError::ReplayRejected {
            delivery_id: "deliv-once-1".to_string(),
            reason: ReplayGuardError::DuplicateConsumption,
        })
    );

    // Different payload reusing the same delivery ID must fail closed as a conflict.
    let body_b = sample_pr_payload("Tampered replay PR", "second body", false);
    let req_conflict = signed_request("pull_request", "deliv-once-1", secret, body_b)?;
    assert_eq!(
        ingest_webhook_once(
            &mut guard,
            &req_conflict,
            secret,
            DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ),
        Err(GithubForgeError::ReplayRejected {
            delivery_id: "deliv-once-1".to_string(),
            reason: ReplayGuardError::ConflictingNonceReuse,
        })
    );

    // Distinct delivery ID succeeds cleanly.
    let body_c = sample_check_suite_payload(Some("success"));
    let req_c = signed_request("check_suite", "deliv-once-2", secret, body_c)?;
    let event_c = ingest_webhook_once(&mut guard, &req_c, secret, DEFAULT_MAX_WEBHOOK_BODY_BYTES)?;
    assert_eq!(event_c.delivery_id, "deliv-once-2");
    assert_eq!(guard.consumed_count(), 2);
    Ok(())
}

#[test]
fn forged_signature_does_not_consume_replay_slot_and_quarantine_fails_closed()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-replay-signing-key";
    let mut guard = GithubWebhookReplayGuard::new();
    let body = sample_pr_payload("Clean PR", "legit body", false);
    let valid_req = signed_request("pull_request", "deliv-forged-1", secret, body)?;

    // Invalid signature fails before mutating the replay ledger.
    assert_eq!(
        ingest_webhook_once(
            &mut guard,
            &valid_req,
            b"wrong-secret",
            DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ),
        Err(GithubForgeError::InvalidSignature)
    );
    assert!(guard.is_empty());

    // Legitimate delivery with the same delivery ID is still admitted once.
    let admitted = ingest_webhook_once(
        &mut guard,
        &valid_req,
        secret,
        DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    )?;
    assert_eq!(admitted.delivery_id, "deliv-forged-1");
    assert_eq!(guard.consumed_count(), 1);

    // Quarantined guard rejects even fresh deliveries.
    guard.quarantine(QuarantineReason::UncertainCommit);
    let fresh_body = sample_check_suite_payload(Some("success"));
    let fresh_req = signed_request("check_suite", "deliv-after-quarantine", secret, fresh_body)?;
    assert_eq!(
        ingest_webhook_once(
            &mut guard,
            &fresh_req,
            secret,
            DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ),
        Err(GithubForgeError::ReplayRejected {
            delivery_id: "deliv-after-quarantine".to_string(),
            reason: ReplayGuardError::Quarantined(QuarantineReason::UncertainCommit),
        })
    );
    Ok(())
}

#[test]
fn egress_builds_admitted_canonical_requests_with_secret_slot_and_verdict_idempotency()
-> Result<(), GithubForgeError> {
    let verdict = MergeGateVerdict {
        change_id: "gh:OnixResearch/kiln2#pr-42".to_string(),
        admitted: true,
        reasons: Vec::new(),
        gate_digest: Blake3Hex64::hash_bytes(b"live-egress-verdict"),
    };
    let target =
        GithubEgressTarget::github_com("OnixResearch/kiln2", DEFAULT_GITHUB_CREDENTIAL_SLOT);

    let status_req = build_commit_status_request(
        &target,
        &verdict,
        TEST_SHA,
        "kiln2/merge-gate",
        Some("https://cockpit.kiln.example/verdicts/42"),
    )?;
    assert_eq!(status_req.method(), HttpMethod::Post);
    assert_eq!(
        status_req.url().as_str(),
        format!("https://api.github.com/repos/OnixResearch/kiln2/statuses/{TEST_SHA}")
    );
    assert_eq!(
        status_req.profiles().tls.minimum_version(),
        TlsVersion::Tls13
    );
    assert_eq!(
        status_req.profiles().destination.address_policy(),
        AddressPolicy::public_only()
    );
    assert_eq!(status_req.profiles().redirect, RedirectProfile::deny());
    assert_eq!(
        status_req
            .idempotency()
            .map(bounded_http_core::IdempotencyIdentity::as_str),
        Some(verdict.gate_digest.to_wire().as_str())
    );
    assert!(
        status_req
            .secret_headers()
            .iter()
            .any(|h| h.name().as_str() == "authorization"
                && h.slot().as_str() == DEFAULT_GITHUB_CREDENTIAL_SLOT)
    );
    assert!(
        status_req
            .public_headers()
            .iter()
            .all(|h| !h.name().is_sensitive())
    );

    let check_req = build_check_run_request(&target, &verdict, "kiln2-merge-gate", TEST_SHA)?;
    assert_eq!(
        check_req.url().as_str(),
        "https://api.github.com/repos/OnixResearch/kiln2/check-runs"
    );
    assert_eq!(
        check_req
            .idempotency()
            .map(bounded_http_core::IdempotencyIdentity::as_str),
        Some(verdict.gate_digest.to_wire().as_str())
    );

    let mut client = GithubEgressClient::new(target, BoundedLoopbackGithubTransport::default());
    let r1 = client.publish_commit_status(&verdict, TEST_SHA, "kiln2/merge-gate", None)?;
    let r2 = client.publish_check_run(&verdict, "kiln2-merge-gate", TEST_SHA)?;
    assert_eq!(r1.status, 201);
    assert_eq!(r2.status, 201);
    assert_eq!(
        r1.idempotency_key.as_deref(),
        Some(verdict.gate_digest.to_wire().as_str())
    );
    assert_eq!(client.transport().dispatched().len(), 2);
    Ok(())
}

#[test]
fn egress_rejects_plaintext_http_private_loopback_disallowed_host_and_secret_leaks() {
    let verdict = MergeGateVerdict {
        change_id: "gh:OnixResearch/kiln2#pr-42".to_string(),
        admitted: true,
        reasons: Vec::new(),
        gate_digest: Blake3Hex64::hash_bytes(b"deny-egress"),
    };
    let leaked = sample_secret_token();

    let mut plaintext =
        GithubEgressTarget::github_com("OnixResearch/kiln2", DEFAULT_GITHUB_CREDENTIAL_SLOT);
    plaintext.api_base_url = "http://api.github.com".to_string();
    assert_eq!(
        build_check_run_request(&plaintext, &verdict, "kiln2-merge-gate", TEST_SHA),
        Err(GithubForgeError::InvalidEndpointUrl(
            UrlError::UnsupportedScheme
        ))
    );

    let mut loopback =
        GithubEgressTarget::github_com("OnixResearch/kiln2", DEFAULT_GITHUB_CREDENTIAL_SLOT);
    loopback.api_base_url = "https://127.0.0.1".to_string();
    loopback.allowed_hosts = vec!["127.0.0.1".to_string()];
    assert_eq!(
        build_check_run_request(&loopback, &verdict, "kiln2-merge-gate", TEST_SHA),
        Err(GithubForgeError::DestinationRejected(
            DestinationError::AddressClassDenied(AddressClass::Loopback)
        ))
    );

    let mut private_ip =
        GithubEgressTarget::github_com("OnixResearch/kiln2", DEFAULT_GITHUB_CREDENTIAL_SLOT);
    private_ip.api_base_url = "https://10.0.0.5".to_string();
    private_ip.allowed_hosts = vec!["10.0.0.5".to_string()];
    assert_eq!(
        build_commit_status_request(&private_ip, &verdict, TEST_SHA, "kiln2/gate", None),
        Err(GithubForgeError::DestinationRejected(
            DestinationError::AddressClassDenied(AddressClass::Private)
        ))
    );

    let mut disallowed_host =
        GithubEgressTarget::github_com("OnixResearch/kiln2", DEFAULT_GITHUB_CREDENTIAL_SLOT);
    disallowed_host.api_base_url = "https://evil.example".to_string();
    assert_eq!(
        build_check_run_request(&disallowed_host, &verdict, "kiln2-merge-gate", TEST_SHA),
        Err(GithubForgeError::DestinationRejected(
            DestinationError::HostDenied
        ))
    );

    let mut public_auth =
        GithubEgressTarget::github_com("OnixResearch/kiln2", DEFAULT_GITHUB_CREDENTIAL_SLOT);
    public_auth
        .extra_public_headers
        .push(("Authorization".to_string(), format!("Bearer {leaked}")));
    assert_eq!(
        build_check_run_request(&public_auth, &verdict, "kiln2-merge-gate", TEST_SHA),
        Err(GithubForgeError::InvalidHeader(
            HeaderError::SensitivePublicHeader
        ))
    );

    let raw_secret_slot = GithubEgressTarget::github_com("OnixResearch/kiln2", leaked);
    assert_eq!(
        build_check_run_request(&raw_secret_slot, &verdict, "kiln2-merge-gate", TEST_SHA),
        Err(GithubForgeError::SecretScreenViolation {
            field: "credential_slot"
        })
    );
}

#[test]
fn ingress_rejects_loopback_webhook_and_secret_bearing_header_without_mutating_replay()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-webhook-secret";
    let mut guard = GithubWebhookReplayGuard::new();
    let body = sample_pr_payload("Clean title", "Clean body", false);

    let mut loopback_req = signed_request("pull_request", "deliv-ssrf-1", secret, body.clone())?;
    loopback_req.endpoint_url = "https://127.0.0.1/github/webhook".to_string();
    assert_eq!(
        ingest_webhook_once(
            &mut guard,
            &loopback_req,
            secret,
            DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ),
        Err(GithubForgeError::DestinationRejected(
            DestinationError::AddressClassDenied(AddressClass::Loopback)
        ))
    );
    assert!(guard.is_empty());

    let mut secret_hdr_req = signed_request("pull_request", "deliv-hdr-sec-1", secret, body)?;
    secret_hdr_req
        .headers
        .push(("X-Custom-Note".to_string(), sample_secret_token()));
    assert_eq!(
        ingest_webhook_once(
            &mut guard,
            &secret_hdr_req,
            secret,
            DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ),
        Err(GithubForgeError::SecretScreenViolation { field: "headers" })
    );
    assert!(guard.is_empty());
    Ok(())
}

#[test]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.accepted]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.rejected]
fn molten_vcs_core_validates_github_commits_trees_and_refs() -> Result<(), GithubForgeError> {
    use molten_vcs_core::{
        VcsBlob, VcsCommit, VcsDigest, VcsFileMode, VcsModelError, VcsTree, VcsTreeEntry,
    };

    let blob = VcsBlob::from_bytes(b"fn main() {}\n".to_vec());
    let entry = VcsTreeEntry::new(
        "src/main.rs".to_string(),
        blob.digest,
        VcsFileMode::Regular,
        blob.size_bytes,
    )?;
    let tree = VcsTree::from_entries(vec![entry])?;
    let commit = VcsCommit::new(molten_vcs_core::VcsRevisionDraft {
        parents: Vec::new(),
        tree_digest: tree.digest.clone(),
        author: "onix-bot".to_string(),
        timestamp_epoch: 1_700_000_000,
        message: "Wave 6 VCS core check".to_string(),
        git_oid: Some(TEST_SHA.to_string()),
    })?;
    assert_eq!(
        crate::validate_github_commit_metadata(
            "OnixResearch/kiln2",
            "refs/heads/main",
            &commit,
            &tree
        )?,
        commit.commit_digest
    );
    for bad_ref in ["main", "refs/heads/../escape", "refs/heads/feat@{0}"] {
        assert!(matches!(
            crate::validate_github_commit_metadata("OnixResearch/kiln2", bad_ref, &commit, &tree),
            Err(GithubForgeError::VcsModel(
                VcsModelError::InvalidIdentifier { .. }
            ))
        ));
    }
    let mut bad_commit = commit.clone();
    bad_commit.commit_digest = VcsDigest::of_bytes(b"tampered");
    assert!(matches!(
        crate::validate_github_commit_metadata(
            "OnixResearch/kiln2",
            "refs/heads/main",
            &bad_commit,
            &tree
        ),
        Err(GithubForgeError::VcsModel(
            VcsModelError::CommitDigestMismatch { .. }
        ))
    ));
    let other_tree = VcsTree::from_entries(Vec::new())?;
    assert!(matches!(
        crate::validate_github_commit_metadata(
            "OnixResearch/kiln2",
            "refs/heads/main",
            &commit,
            &other_tree
        ),
        Err(GithubForgeError::VcsModel(
            VcsModelError::TreeDigestMismatch { .. }
        ))
    ));
    Ok(())
}

#[test]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.rejected]
fn molten_vcs_core_rejects_malformed_github_oids_and_traversal_refs_without_replay_mutation()
-> Result<(), GithubForgeError> {
    let secret = b"kiln2-vcs-secret";
    let mut guard = GithubWebhookReplayGuard::new();
    let bad_ref_body = serde_json::json!({
        "action": "synchronize",
        "number": 42,
        "repository": { "full_name": "OnixResearch/kiln2" },
        "pull_request": {
            "title": "Clean",
            "body": "Clean",
            "draft": false,
            "head": { "sha": TEST_SHA, "ref": "../escape" },
            "base": { "sha": TEST_SHA, "ref": "main" },
            "user": { "login": "onix-bot" }
        }
    })
    .to_string()
    .into_bytes();
    let bad_ref_req = signed_request("pull_request", "deliv-bad-ref", secret, bad_ref_body)?;
    assert!(matches!(
        ingest_webhook_once(
            &mut guard,
            &bad_ref_req,
            secret,
            DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ),
        Err(GithubForgeError::InvalidField {
            field: "pull_request.head.ref",
            ..
        })
    ));
    assert!(guard.is_empty());

    assert!(matches!(
        GitRevision::new("head_sha", TEST_SHA.to_ascii_uppercase()),
        Err(GithubForgeError::InvalidField {
            field: "head_sha",
            ..
        })
    ));
    assert!(matches!(
        GitRevision::new("head_sha", "0123456789abcdef".to_string()),
        Err(GithubForgeError::InvalidField {
            field: "head_sha",
            ..
        })
    ));
    Ok(())
}
