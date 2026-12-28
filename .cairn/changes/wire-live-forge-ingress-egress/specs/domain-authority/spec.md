## ADDED Requirements

### Requirement: Bounded-HTTP live GitHub webhook ingress and single-writer egress envelopes

r[kiln2.domain_authority.live_github_forge_io] `kiln-forge-github` MUST validate every live inbound GitHub webhook through `bounded-http-core::CanonicalRequest::admit`, constant-time `verify_webhook_signature` (`X-Hub-Signature-256`), `secret-screen-core` hygiene, and `GithubWebhookReplayGuard` (`ReplayNamespace::GithubWebhookDelivery`), and MUST project every authoritative `MergeGateVerdict` into a `bounded-http-core::CanonicalRequest` egress envelope for commit-status or check-run publication pinned to `TlsVersion::Tls13`, `AddressPolicy::public_only()`, `RedirectProfile::deny()`, `SecretHeader` bearer credentials, and an `IdempotencyIdentity` bound to `verdict.gate_digest`, with `#![forbid(unsafe_code)]`, zero `reqwest`, zero `openssl-sys`, and zero SQLite.

#### Scenario: Authenticated GitHub webhook ingress and single-writer egress envelope admit deterministically

r[kiln2.domain_authority.live_github_forge_io.accepted]
- GIVEN a well-formed HTTPS GitHub `pull_request` or `check_suite` webhook with a valid `X-Hub-Signature-256` HMAC, fresh `X-GitHub-Delivery` ID, and secret-free fields, plus an authoritative `MergeGateVerdict` with a valid bearer token
- WHEN `ingest_webhook_once` admits the webhook and `build_commit_status_request` / `build_check_run_request` constructs the outbound `CanonicalRequest`
- THEN ingress MUST commit the consume-once replay slot and emit a deterministic `GithubIngressEvent` + `MergeTrainEntry`
- AND egress MUST produce an admitted `bounded-http-core::CanonicalRequest` carrying bearer auth exclusively in `secret_headers` and `verdict.gate_digest` as its idempotency identity with zero secret echo in public headers or logs.

#### Scenario: Forged signature, duplicate delivery, secret leak, or unsafe egress target fails closed

r[kiln2.domain_authority.live_github_forge_io.rejected]
- GIVEN a GitHub webhook with an invalid HMAC, oversized body, ASCII control bytes, secret-bearing field, or replayed `X-GitHub-Delivery` ID, OR an outbound egress request targeting plaintext HTTP, a private/loopback address, a bearer token placed in public headers, or a verdict containing a secret token
- WHEN `ingest_webhook_once` or the outbound egress builder executes
- THEN `kiln-forge-github` MUST fail closed with a typed `GithubForgeError` (`InvalidSignature`, `ReplayRejected`, `SecretScreenViolation`, `InvalidEndpointUrl`, `DestinationRejected`, or `InvalidHeader`)
- AND MUST NOT mutate replay state on pre-replay rejection or emit any outbound `CanonicalRequest`.

### Requirement: Live Radicle patch/COB ingress framing and receipt-gated non-shell egress plans

r[kiln2.domain_authority.live_radicle_forge_io] `kiln-forge-radicle` MUST ingest live Radicle patch and COB event frames through bounded size/control-byte checks, `secret-screen-core` hygiene, and `RadicleEventReplayGuard` (`ReplayNamespace::RadicleCobEvent`) without duplicating replay bookkeeping against `kiln-forge-github`, and MUST gate every live Radicle mutation or publication egress command plan on a non-deserializable `AuthorizedPublicationReceipt` minted by `OperatorPublicationGuard::authorize` (`explicit_operator_authority == true` and non-empty secret-screened `operator_attestation`), emitting direct non-shell `rad` argvs with zero `git2`, zero `libpijul`, zero `.py`/`.sh` shell glue, and `#![forbid(unsafe_code)]`.

#### Scenario: Fresh Radicle patch/COB frame and explicitly authorized publication emit deterministic egress plans

r[kiln2.domain_authority.live_radicle_forge_io.accepted]
- GIVEN a bounded, secret-free Radicle patch or COB JSON frame with a fresh event receipt and a `RadicleMutationCommand` paired with an `AuthorizedPublicationReceipt` minted under `explicit_operator_authority = true`
- WHEN `ingest_radicle_frame_once` and `build_authorized_radicle_egress_plan` execute
- THEN ingress MUST record the event once under `ReplayNamespace::RadicleCobEvent` and project a deterministic `RadicleIngressEvent` + `MergeTrainEntry`
- AND egress MUST verify the receipt digest binding and emit a direct non-shell `rad` command argv with zero Vein clone diagnostics across `replay.rs`.

#### Scenario: Unapproved publication, mismatched receipt, duplicate event, or shell-injection field fails closed

r[kiln2.domain_authority.live_radicle_forge_io.rejected]
- GIVEN a Radicle mutation command lacking `explicit_operator_authority = true`, carrying an empty or secret-bearing `operator_attestation`, paired with a receipt whose `authorization_digest` or `rid` does not match the command, OR a duplicate/oversized/control-byte-tainted Radicle event frame
- WHEN `OperatorPublicationGuard::authorize`, `build_authorized_radicle_egress_plan`, or `ingest_radicle_frame_once` executes
- THEN `kiln-forge-radicle` MUST fail closed with a typed `RadicleForgeError` (`OperatorAuthorityRequired`, `EmptyOperatorAttestation`, `SecretScreenViolation`, `ReplayRejected`, `PayloadTooLarge`, or `InvalidField`)
- AND MUST NOT emit any executable Radicle mutation command.
