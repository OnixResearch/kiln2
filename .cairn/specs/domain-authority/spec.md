# Domain Authority Specification

## Purpose

Defines the `domain-authority` capability for `OnixResearch/kiln2`: pure `#![no_std]` exclusive claim leasing and atomic host transfer, `FleetDisruptionBudget` and Raft quorum zero-downtime host drain, Vein/Octet/Kamacite and Ban 5 merge-train admission, consume-once replay and revocation policy enforcement, and the five Ouroboros constitutional brakes.

## Requirements

### Requirement: Exclusive claim leases and atomic host transfer

r[kiln2.domain_authority.claims] `kiln-domain::claims::ClaimRegistry` MUST enforce exclusive hierarchical and whole-target (`.`) claim leases with strictly monotonic fencing tokens (`fence`), per-holder cap `MAX_CLAIMS_PER_HOLDER = 6`, narrow lease cap `MAX_NARROW_LEASE_MS = 14_400_000` (4 hours), whole-repo lease cap `MAX_WHOLE_REPO_LEASE_MS = 1_200_000` (20 minutes) requiring `force_whole = true` and a non-empty `whole_reason`, whole-repo renewal limits (`MAX_WHOLE_REPO_RENEWALS = 1` and `MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL = 3`), `secret-screen-core` hygiene screening on `purpose` and `whole_reason`, and atomic `transfer_host` migration that updates `holder.host` and advances `fence` without releasing scope fences.

#### Scenario: Exclusive claim acquisition and atomic host transfer advance fence monotonically

r[kiln2.domain_authority.claims.transfer]
- GIVEN an active `ClaimLease` held by session `S` on `host-a` with fence `F` and non-overlapping scopes
- WHEN `ClaimRegistry::transfer_host` migrates the claim to distinct non-empty `host-b` with `expected_fence = F`
- THEN `holder.host` MUST transition atomically to `host-b` without dropping any claimed scopes
- AND the returned `ClaimTransferOutcome` MUST record `new_fence > F` matching `ClaimRegistry::current_fence()`.

#### Scenario: Overlapping scopes, stale fences, cap breaches, and secret violations fail closed

r[kiln2.domain_authority.claims.rejected]
- GIVEN a claim request with empty scopes, a secret-bearing `purpose` or `whole_reason`, an overlapping scope held by another session, an active claim count at `MAX_CLAIMS_PER_HOLDER`, a whole-repo `.` claim missing `force_whole` or `whole_reason`, a lease exceeding its cap, a renewal with fewer than 3 touched units on a whole-repo claim, or a stale `expected_fence`
- WHEN `ClaimRegistry` validates the acquisition, renewal, transfer, or release
- THEN the registry MUST fail closed with the corresponding `ClaimError` variant
- AND existing leases and fencing tokens MUST remain unmodified.

### Requirement: FleetDisruptionBudget and Raft quorum zero-downtime host drain

r[kiln2.domain_authority.drain] `kiln-domain::drain` (`HostDrainPlan` and `HostDrainState`) MUST validate `FleetDisruptionBudget` (`min_available` and `max_unavailable`), strict majority Raft quorum (`raft_quorum_size(voters) = voters / 2 + 1`), and hardware-pinned workload override policy (`allow_pinned_stop`) before emitting a deterministic BLAKE3-addressed drain plan across ordered stages (`CordonHost`, `TransferRaftLeaders`, `EvacuateGuests`, `TransferAgentClaims`, `StopPinnedWorkloads`, `VerifyEvacuation`). `HostDrainState` MUST halt fail-closed in `DrainOutcome::HaltedUncertain` upon any `Uncertain` stage observation and MUST refuse `EvacuatedReadyForMaintenance` while any host-bound claim remains in `ClaimRegistry`.

#### Scenario: Admitted host drain evacuates claims and reaches maintenance readiness

r[kiln2.domain_authority.drain.accepted]
- GIVEN a `HostDrainRequest` with distinct non-empty `host` and `destination_host`, sufficient `FleetDisruptionBudget`, `raft_voters_healthy_after_drain >= raft_quorum_size(raft_voters_total)`, and no unapproved pinned workloads
- WHEN all planned stages complete, `transfer_all_host_claims` atomically migrates every claim bound to `host`, and `verify_evacuation` checks the live `ClaimRegistry`
- THEN `verify_evacuation` MUST confirm zero remaining claims on `host`
- AND `HostDrainState::ready_for_maintenance()` MUST become `true` only after `DrainOutcome::EvacuatedReadyForMaintenance`.

#### Scenario: Budget breach, Raft quorum loss, pinned workloads, or Uncertain stage fails closed

r[kiln2.domain_authority.drain.rejected]
- GIVEN a drain request that breaches `FleetDisruptionBudget`, drops healthy Raft voters below strict majority quorum, includes `pinned_workload_ids` with `allow_pinned_stop = false`, leaves host-bound claims active, or observes `DrainStageStatus::Uncertain`
- WHEN `HostDrainPlan::plan`, `observe_stage`, or `verify_evacuation` runs
- THEN the operation MUST fail closed (`DisruptionBudgetBreached`, `RaftQuorumBreached`, `PinnedWorkloadsRequireOverride`, `HostClaimsStillActive`, or `HaltedUncertain` / `DrainHalted`)
- AND `ready_for_maintenance()` MUST remain `false`.

### Requirement: Vein, Octet, Kamacite, and Ban 5 merge-train admission gate

r[kiln2.domain_authority.merge_train] `kiln-domain::merge_train::evaluate_merge_gate` MUST enforce fail-closed merge-train admission requiring `octet_seams_passed = true`, zero weaker semantic drift or concrete witnesses (`VeinDriftFinding`), valid chained Kamacite + `compiler-lab` `ProofCertReceipt` entries restricted strictly to `STRICT_LEAN_AXIOMS` (`propext`, `Classical.choice`, `Quot.sound`) whenever `EquivCerts.lean` or `RustNickelEquivCerts.lean` is modified, and at least one passing Ban 5 production-entrypoint `NegativeDenyReceipt` whenever any file in `SECURITY_GATE_FILES` (`capabilities.rs`, `merge_train.rs`, `drain.rs`, `claims.rs`, `admission.rs`) is modified, emitting a deterministic BLAKE3 `gate_digest`.

#### Scenario: Clean merge-train candidate with valid proof and Ban 5 receipts is admitted

r[kiln2.domain_authority.merge_train.accepted]
- GIVEN a `MergeTrainInput` with non-empty `change_id` and `repo`, `octet_seams_passed = true`, zero weaker drift findings, valid Lean proof receipts using only `STRICT_LEAN_AXIOMS` for touched cert files, and passing `NegativeDenyReceipt` entries for touched security-gate files
- WHEN `evaluate_merge_gate` evaluates the candidate
- THEN it MUST return `MergeGateVerdict` with `admitted = true`, empty `reasons`, and a deterministic `gate_digest`.

#### Scenario: Semantic drift, unapproved Lean axiom, or missing Ban 5 receipt denies merge

r[kiln2.domain_authority.merge_train.rejected]
- GIVEN a `MergeTrainInput` where `octet_seams_passed = false`, a `VeinDriftFinding` reports `strictly_weaker = true` or `has_concrete_witness = true`, a touched Lean cert lacks a passing receipt or uses an axiom outside `STRICT_LEAN_AXIOMS`, or a touched security-gate file lacks a passing `NegativeDenyReceipt`
- WHEN `evaluate_merge_gate` evaluates the candidate
- THEN it MUST emit `admitted = false` with explicit diagnostic `reasons`
- AND the merge train MUST NOT admit the change.

### Requirement: Consume-once replay ledger and revocation currentness policy guards

r[kiln2.domain_authority.replay_revocation] `kiln-domain::authority::ConsumeOnceReplayLedger` (backed by `replay-ledger-core`) MUST enforce domain-separated consume-once admission across `GithubWebhookDelivery`, `RadicleCobEvent`, and `ClaimTransferToken` namespaces with positive authority generations (`>= 1`), rejecting duplicate consumptions, conflicting nonce reuse, empty fields, and quarantined gates fail closed. `kiln-domain::authority::RevocationPolicyGuard` (backed by `revocation-view-core`) MUST verify revocation snapshot source, minimum generation, effective time window, completeness, and authenticity before admitting any credential identifier.

#### Scenario: First nonce consumption and current complete verified revocation snapshot succeed

r[kiln2.domain_authority.replay_revocation.accepted]
- GIVEN an open `ConsumeOnceReplayLedger` with a fresh non-empty nonce and positive generation, and a complete verified `RevocationSnapshot` within its effective window at or above `minimum_generation`
- WHEN `consume_once` and `admit_credential_id` execute for a non-revoked credential
- THEN `consume_once` MUST commit the slot and return a deterministic `ReplayReceipt`
- AND `admit_credential_id` MUST admit the credential.

#### Scenario: Replay, conflicting nonce, quarantined gate, revoked credential, or stale snapshot fails closed

r[kiln2.domain_authority.replay_revocation.rejected]
- GIVEN a repeated nonce, a nonce reused with a different payload, a zero authority generation, a quarantined replay ledger, a revoked credential ID, or a revocation snapshot that is expired, not yet effective, below `minimum_generation`, partial, or unverified
- WHEN replay or revocation admission runs
- THEN the guard MUST fail closed with `DuplicateConsumption`, `ConflictingNonceReuse`, `Quarantined`, `CredentialRevoked`, or `SnapshotNotCurrent`
- AND MUST NOT authorize the operation.

### Requirement: Ouroboros five constitutional brakes and previous-generation verifier law

r[kiln2.domain_authority.ouroboros] `kiln-domain::ouroboros::evaluate_ouroboros_proposal` (`kiln2.ouroboros-constitution.v1`) MUST enforce all five constitutional brakes fail closed: (1) channel isolation strictly under `ouroboros/<slug>` (forbidding `main`), (2) previous-generation verifier law requiring `candidate_gen != trusted_verifier_gen`, (3) circuit breaker capping autonomous retries at `MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT = 2` per incident fingerprint (`CircuitOpenEscalation`), (4) both `differential_parity_passed = true` and `rising_tide_promoted = true`, and (5) Constitutional TCB freeze across `CONSTITUTIONAL_TCB_PREFIXES`, `CONSTITUTIONAL_TCB_FILES`, and any path-traversal or backslash path requiring `TcbApprovalAttestation::HumanWithBan5NegativeDeny`. Every `OuroborosVerdict` MUST include non-empty `non_claims`, and `kiln2 ouroboros-check` MUST exit non-zero unless `OuroborosDecision::AutonomousMergeAdmitted` is reached.

#### Scenario: Clean isolated non-TCB candidate verified by distinct trusted generation is admitted

r[kiln2.domain_authority.ouroboros.accepted]
- GIVEN an `OuroborosCandidate` on channel `ouroboros/<slug>` with `candidate_gen != trusted_verifier_gen`, `prior_attempts < 2`, `differential_parity_passed = true`, `rising_tide_promoted = true`, and only non-TCB changed files
- WHEN `evaluate_ouroboros_proposal` and `kiln2 ouroboros-check` run
- THEN the verdict MUST be `OuroborosDecision::AutonomousMergeAdmitted` with non-empty `non_claims` and a deterministic `verdict_digest`
- AND `kiln2 ouroboros-check` MUST exit with status `0`.

#### Scenario: Constitutional brake violation blocks autonomous merge fail closed

r[kiln2.domain_authority.ouroboros.rejected]
- GIVEN an `OuroborosCandidate` targeting `main`, self-attesting with `candidate_gen == trusted_verifier_gen`, failing differential parity or Rising-Tide promotion, reaching `prior_attempts >= 2`, or modifying a frozen TCB path (such as `deny.toml`, `crates/kiln-conformance/**`, or traversal `../`) without `TcbApprovalAttestation::HumanWithBan5NegativeDeny`
- WHEN `evaluate_ouroboros_proposal` and `kiln2 ouroboros-check` run
- THEN the decision MUST be `Rejected`, `CircuitOpenEscalation`, or `HumanApprovalRequired`
- AND `kiln2 ouroboros-check` MUST exit non-zero without admitting autonomous merge.

### Requirement: Shared forge replay guard with strict namespace isolation

r[kiln2.domain_authority.forge_replay_consolidation] `kiln-forge-github` and `kiln-forge-radicle` MUST share replay-ledger bookkeeping without duplicating `consumed_count`/`is_empty` wrapper logic while enforcing strict namespace separation between `ReplayNamespace::GithubWebhookDelivery` and `ReplayNamespace::RadicleCobEvent` so identical nonce strings in different forge namespaces never collide or bypass consume-once rejection.

#### Scenario: Consolidated forge replay guards preserve namespace isolation and eliminate Vein clone seams

r[kiln2.domain_authority.forge_replay_consolidation.accepted]
- GIVEN a GitHub webhook delivery ID and a Radicle COB event OID sharing the same nonce text processed by their respective forge replay guards
- WHEN both guards admit their first delivery and reject duplicate replays
- THEN both forge replay suites MUST pass with zero `vein/algo-equiv` or `vein/type-shape-clone` diagnostics between `crates/kiln-forge-github/src/replay.rs` and `crates/kiln-forge-radicle/src/replay.rs`.

#### Scenario: Duplicate delivery or conflicting payload replay in either forge fails closed

r[kiln2.domain_authority.forge_replay_consolidation.rejected]
- GIVEN a repeated delivery ID or conflicting payload hash submitted to either forge replay guard
- WHEN replay admission runs
- THEN the guard MUST fail closed with a typed replay error without advancing the receipt state.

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

### Requirement: Autonomous No-Cairn-No-Land daemon loop with narrow claim fencing and `cairn land` archival

r[kiln2.domain_authority.cairn_autonomous_daemon_loop] `kiln2 ouroboros-daemon` (`crates/kiln-cli`), `scripts/cairn_self_build.nu`, and `workflows/cairn-self-build.ncl` MUST execute autonomous self-builds strictly through the No-Cairn-No-Land pipeline: selecting only implementation-ready changes via `cairn change next`, synthesizing and acquiring narrow non-overlapping Kiln claims via `cairn footprints kiln-claims` (`unmapped_paths == []`, `has_conflicts == false`, `<= 6` claims per holder), isolating edits strictly to channel `ouroboros/cairn-<slug>` and the change's declared `footprint.json`, verifying Valence Ed25519 + 16 KiB Bao CAS attestations and `evaluate_cairn_only_self_build`, landing exclusively via `cairn land <slug> --today --execute`, and deterministically releasing claims on completion or failure with zero `.py`/`.sh` scripts, zero shell glue, and zero Nix.

#### Scenario: Ready non-TCB Cairn change passes verification and archives cleanly through `cairn land`

r[kiln2.domain_authority.cairn_autonomous_daemon_loop.accepted]
- GIVEN an implementation-ready Cairn change `<slug>` with clean narrow `cairn footprints kiln-claims`, isolated on `ouroboros/cairn-<slug>`, touching only files inside its declared footprint, verified by a distinct trusted previous-generation binary with valid Valence Ed25519 and 16 KiB Bao CAS attestations
- WHEN `kiln2 ouroboros-daemon` and `workflows/cairn-self-build.ncl` execute one autonomous cycle
- THEN the daemon MUST acquire and fence the narrow claim, admit `evaluate_cairn_only_self_build`, archive the change via `cairn land <slug> --today --execute`, release the claim deterministically, and emit a cycle receipt with non-empty `non_claims`.

#### Scenario: Missing Cairn, conflicting claim, out-of-footprint edit, or unverified attestation halts fail closed

r[kiln2.domain_authority.cairn_autonomous_daemon_loop.rejected]
- GIVEN a proposed autonomous edit with no ready Cairn change, a `cairn footprints kiln-claims` conflict or unmapped path, any modified file outside `declared_footprint`, a channel not equal to `ouroboros/cairn-<slug>`, a failed `--merge-safety --git-diff --strict` check, or an invalid Valence Ed25519 / Bao CAS attestation
- WHEN `kiln2 ouroboros-daemon` or `scripts/cairn_self_build.nu` evaluates the cycle
- THEN the daemon MUST fail closed without running `cairn land` or mutating `main`, release any held claim deterministically, and exit non-zero.

### Requirement: Non-bypassable five Ouroboros Constitutional Brakes across daemon and Lattice workflows

r[kiln2.domain_authority.ouroboros_daemon_constitutional_brakes] `kiln2 ouroboros-daemon` and `workflows/ouroboros-{bootstrap,self-heal,rollout}.ncl` MUST enforce all five Constitutional Brakes from `crates/kiln-domain/src/ouroboros.rs` without bypass: (1) strict `ouroboros/cairn-<slug>` channel isolation forbidding `main`, (2) previous-generation verifier law requiring `candidate_gen != trusted_verifier_gen`, (3) circuit breaker halting at `MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT = 2` (`CircuitOpenEscalation`), (4) both `differential_parity_passed = true` and `rising_tide_promoted = true` (`min_distinct_physical_hosts >= 2`, zero `cassette_replay` substitution, zero shell glue), and (5) Constitutional TCB freeze over `CONSTITUTIONAL_TCB_PREFIXES`, `CONSTITUTIONAL_TCB_FILES` (including `workflows/pre-commit.ncl` and `workflows/pre-commit-prelude.ncl`), and path-traversal inputs requiring `TcbApprovalAttestation::HumanWithBan5NegativeDeny`, while preserving all Day-0 workspace ceilings (`<= 8` crates, `<= 12_000` prod LOC, 0 CVEs / 0 `deny.toml` ignores, `#![forbid(unsafe_code)]`, 4/7 pure-core crates).

#### Scenario: Distinct-generation multi-host promoted non-TCB cycle passes all five brakes

r[kiln2.domain_authority.ouroboros_daemon_constitutional_brakes.accepted]
- GIVEN an autonomous daemon candidate on `ouroboros/cairn-<slug>` with `candidate_gen != trusted_verifier_gen`, `prior_attempts < 2`, `differential_parity_passed = true`, `rising_tide_promoted = true` across at least 2 distinct physical hosts with zero shell glue, and zero TCB paths touched
- WHEN `kiln2 ouroboros-daemon` evaluates the candidate and `lattice lint --strict` + `lattice sim --all-branches` validate `workflows/ouroboros-{bootstrap,self-heal,rollout}.ncl`
- THEN `OuroborosDecision::AutonomousMergeAdmitted` MUST be reached with non-empty `non_claims` and all Lattice workflows MUST pass strict lint and branch simulation with zero shell-glue findings.

#### Scenario: Self-attestation, exhausted circuit breaker, cassette substitution, or unapproved TCB edit halts autonomous merge

r[kiln2.domain_authority.ouroboros_daemon_constitutional_brakes.rejected]
- GIVEN a daemon cycle targeting `main`, self-attesting with `candidate_gen == trusted_verifier_gen`, reaching `prior_attempts >= 2`, substituting `cassette_replay` for `fresh_physical_host`, invoking shell glue (`sh`/`bash`/`python3`), or modifying any frozen TCB path (such as `deny.toml`, `workflows/pre-commit.ncl`, `crates/kiln-conformance/**`, or `../` traversal) without `HumanWithBan5NegativeDeny`
- WHEN `kiln2 ouroboros-daemon` or `kiln-conformance::verify_ouroboros_workflows` executes
- THEN autonomous merge MUST halt fail closed (`Rejected`, `CircuitOpenEscalation`, or `HumanApprovalRequired`), `cairn land` MUST NOT execute, and the daemon MUST exit non-zero.

### Requirement: Pure `#![no_std]` Aspen retention and coordination delegation in `kiln-domain`

r[kiln2.domain_authority.aspen_retention_and_coordination_delegation] `kiln-domain::bao_cas` MUST delegate GC lease-pinning (`BaoLeasePin`) hold validation, bounded TTL enforcement (`1..=MAX_ASPEN_LEASE_TTL_SECS`), and canonical retention digesting to Aspen's `#![no_std]` `molten-retention-core` (`holds`, `guard`, `vocab`, `digest`), and `kiln-domain::claims` MUST delegate fencing-token monotonicity, logical-time lease-expiry chronology, and coordination field checks to Aspen's `#![no_std]` `molten-coordination-core` (`chronology`, `checks`, fencing tokens). Delegation MUST achieve net subtractive shipped production LOC compression within the `<= 12_000` workspace LOC ceiling and `<= 8` workspace crates limit while preserving `#![no_std]` + `alloc`, `--pure-core` isolation (4/7 pure-core crates), `#![forbid(unsafe_code)]`, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), `0` Octet/Vein findings, Mantle-only `/mantle/store/` store paths, and mandatory non-empty `non_claims`.

#### Scenario: Valid Bao GC lease pin and coordination-fenced claim lifecycle succeed in `#![no_std]`

r[kiln2.domain_authority.aspen_retention_and_coordination_delegation.accepted]
- GIVEN a valid 16 KiB `BaoCasObjectSpec` targeting `/mantle/store/` with a bounded `BaoLeasePin` TTL (`1..=MAX_ASPEN_LEASE_TTL_SECS`) and non-empty `non_claims`, alongside a non-overlapping `ClaimRequest` evaluated at a valid logical timestamp with monotonic fencing token progression
- WHEN `plan_bao_cas_object` delegates retention hold/digest admission to `molten-retention-core` and `ClaimRegistry` delegates chronology, field checks, and fencing progression to `molten-coordination-core` under `cargo check -p kiln-domain --no-default-features --locked`
- THEN `BaoCasPlan` MUST emit a canonical `molten-retention-core` pin digest with non-empty `non_claims`, `ClaimRegistry` MUST advance fencing tokens strictly monotonically and expire leases deterministically by logical chronology, and shipped production LOC in `crates/kiln-domain` MUST decrease net-negatively with `0` CVEs, `0` `deny.toml` ignores, and `0` Octet/Vein findings.

#### Scenario: Out-of-bounds retention hold, non-Mantle store path, stale fence, or expired lease fails closed

r[kiln2.domain_authority.aspen_retention_and_coordination_delegation.rejected]
- GIVEN a `BaoLeasePin` with zero or above-cap TTL, a non-`/mantle/store/` prefix, or empty `non_claims`, OR a `ClaimRegistry` renewal/transfer/release carrying a stale fencing token, regressed/expired logical clock sample, invalid coordination field, or cap breach (`> MAX_CLAIMS_PER_HOLDER`)
- WHEN `molten-retention-core` guard admission or `molten-coordination-core` chronology/fencing validation executes inside `kiln-domain`
- THEN the operation MUST fail closed with a typed `BaoCasError` or `ClaimError` without mutating existing pins, leases, or fencing tokens.

### Requirement: Pure `#![no_std]` Aspen vault catalog and CVE-gated evidence-proof port boundary with TCB freeze enforcement

r[kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation] `kiln-domain::authority` and `kiln-domain::capabilities` MUST directly adopt Aspen's `#![no_std]` `molten-vault-core` (`SecretCatalog`) pending `0`-CVE verification of its `aes-gcm` transitive dependency, guaranteeing zero plaintext secret retention in replicated catalog state, `Debug` formatting, error diagnostics, or serialized receipts. `kiln-domain::ouroboros` and `kiln-domain::rsi` MUST unify verdict attestation digests, hash-chain lineage, Rising-Tide provenance checks, and proof-trace verification behind a zero-CVE pure `#![no_std]` evidence-receipt trait/port boundary with mandatory non-empty `non_claims`, while direct Cargo linkage of `molten-evidence-proof-core` MUST remain gated at compile time by `deny.toml` `[bans]` (`ed25519-dalek >= 3.0.0`, `curve25519-dalek >= 5.0.0`) because upstream `aspen` currently pins `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`), until upstream `aspen` upgrades `molten-evidence-proof-core` to `ed25519-dalek 3.0.0`. Any edit to frozen `CONSTITUTIONAL_TCB_FILES` (`capabilities.rs`, `claims.rs`, `authority.rs`, `ouroboros.rs`, `rsi.rs`) MUST satisfy `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban 5 negative-DENY proofs while upholding `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs / `0` `deny.toml` ignores, `cargo deny check bans` enforcement, and `0` Octet/Vein findings.

#### Scenario: Non-revoked vault lease and zero-CVE evidence-receipt port pass with zero plaintext retention and valid TCB attestation

r[kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation.accepted]
- GIVEN a non-revoked credential scope admitted by `molten-vault-core::SecretCatalog` (with `aes-gcm` verified at `0` CVEs) and a current verified `RevocationPolicyGuard` snapshot, an Ouroboros or RSI candidate evaluated through the zero-CVE `#![no_std]` evidence-receipt trait/port boundary with valid attestation lineage, proof traces, and non-empty `non_claims` while `deny.toml` `[bans]` gates `ed25519-dalek >= 3.0.0` and `curve25519-dalek >= 5.0.0`, and `TcbApprovalAttestation::HumanWithBan5NegativeDeny` when any frozen `CONSTITUTIONAL_TCB_FILES` path is modified
- WHEN `kiln-domain::{authority,capabilities,ouroboros,rsi}` evaluates admission, runs `cargo deny check advisories` and `cargo deny check bans`, and formats `Debug` and serialized JSON receipts
- THEN admission MUST succeed with deterministic evidence-receipt digests and non-empty `non_claims`, `Debug` and serialized outputs MUST contain zero secret plaintext, `cargo deny check bans` MUST pass with `RUSTSEC-2026-0620` blocked at compile time, and TCB freeze verification MUST admit the audited change.

#### Scenario: Revoked vault principal, plaintext leakage, tampered evidence lineage, banned vulnerable `ed25519-dalek`, missing `non_claims`, or unapproved TCB edit fails closed

r[kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation.rejected]
- GIVEN a revoked principal or stale revocation snapshot in `SecretCatalog`, an Ouroboros or RSI evidence bundle with broken evidence-receipt port lineage or invalid proof trace, empty `non_claims`, an attempt to directly link `molten-evidence-proof-core` while upstream pins `ed25519-dalek 2.2` (`RUSTSEC-2026-0620`), OR an edit touching any frozen `CONSTITUTIONAL_TCB_FILES` path under `TcbApprovalAttestation::None` or `TcbApprovalAttestation::HumanOnly`
- WHEN `kiln-domain::{authority,capabilities,ouroboros,rsi}` evaluates the request or `cargo deny check bans` audits the dependency graph
- THEN admission MUST fail closed (`CredentialRevoked`, `SnapshotNotCurrent`, `Rejected`, `HumanApprovalRequired`, or compile-time `cargo deny check bans` rejection) without emitting plaintext secrets or admitting the unapproved or vulnerable change.

### Requirement: Autonomous non-TCB Cairn auto-admission and `lattice orchestration` landing without human diff review

r[kiln2.domain_authority.autonomous_non_tcb_lattice_landing] `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl` MUST auto-admit and emit deterministic `lattice orchestration` auto-land handoff receipts for routine non-TCB Cairns on `ouroboros/cairn-*` channels without requiring human diff review once every deterministic verification gate passes: Rust non-placeholder digest parsing via `Blake3Hex64::parse_non_placeholder_wire`, previous-generation verifier separation (`trusted_verifier_gen != candidate_gen`), Nickel `OuroborosWorkflow` contract evaluation (`NonPlaceholderCommand`, `NonPlaceholderHex64`, `CircuitBreakerRetry`, `NonEmptyStringArray`), `cargo-octet` shift-left and `--pure-core` verification across 4/7 pure-core crates (`0` findings), `vein` duplication and schema-drift verification (`0` findings), `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `deny.toml` `ignore = []`, `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), and `mneme check docs/architecture.mneme --strict --json` (`consistent: true`, `0` diagnostics). Every emitted receipt MUST carry mandatory non-empty `non_claims` and uphold `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `#![forbid(unsafe_code)]`, and Mantle-only builds with zero Nix, Python, or POSIX shell glue.

#### Scenario: Verified non-TCB Cairn auto-admits and hands off to `lattice orchestration` without human diff review

r[kiln2.domain_authority.autonomous_non_tcb_lattice_landing.accepted]
- GIVEN a non-TCB Cairn on an `ouroboros/cairn-*` channel whose changed files stay strictly within its declared footprint and touch zero paths in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES`, with valid distinct non-placeholder `Blake3Hex64::parse_non_placeholder_wire` digests (`trusted_verifier_gen != candidate_gen`), passing `contracts/ouroboros-contracts.ncl` `OuroborosWorkflow` validation, `0` `cargo-octet` (`--pure-core` on 4/7 crates) and `vein` findings, passing `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `ignore = []`), and `mneme check --strict --json` (`consistent: true`, `0` diagnostics)
- WHEN `kiln-cli` evaluates the Cairn through `ouroboros-daemon` and validates the orchestration contract via `contracts/ouroboros-contracts.ncl`
- THEN `kiln-cli` MUST return `DaemonCycleOutcome::LandedReady` with deterministic `cycle_digest`, populated `lattice orchestration` / `cairn land` execution arguments, `claim_released = true`, and mandatory non-empty `non_claims`, requiring zero human diff review.

#### Scenario: Failing gate, placeholder digest, contract violation, or self-attestation blocks autonomous landing fail-closed

r[kiln2.domain_authority.autonomous_non_tcb_lattice_landing.rejected]
- GIVEN a non-TCB Cairn where any required gate fails (`cargo-octet`, `vein`, `cargo deny check bans`, `mneme check --strict`, or `contracts/ouroboros-contracts.ncl` `OuroborosWorkflow` contract evaluation), OR where any digest fails `Blake3Hex64::parse_non_placeholder_wire` (including synthetic repeated-hex placeholder digests), OR where `candidate_gen == trusted_verifier_gen`, an out-of-footprint file is modified, or `prior_attempts >= MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT`
- WHEN `kiln-cli` evaluates autonomous landing eligibility or Nickel evaluates `contracts/ouroboros-contracts.ncl`
- THEN admission MUST fail closed (`DaemonCycleOutcome::Rejected`, `DaemonCycleOutcome::CircuitOpenEscalation`, or Nickel contract error) with empty `land_argv`, `claim_released = true`, and non-empty `non_claims`, preventing autonomous landing.

### Requirement: Hash-bound durable `lattice approvals` gate for Constitutional TCB changes

r[kiln2.domain_authority.durable_lattice_tcb_approval_gate] `crates/kiln-cli` and `contracts/ouroboros-contracts.ncl` MUST route any Cairn touching any path in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (`deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, `crates/kiln-conformance/`, and frozen `kiln-domain` modules) into a hash-bound durable `lattice approvals` / `lattice orchestration approve` gate rather than autonomous landing. Resumption and landing MUST verify an explicit operator approval bound to the exact non-placeholder `Blake3Hex64::parse_non_placeholder_wire` approval target digest (covering `candidate_gen`, `cairn_receipt_hash`, `workflow_content_hash`, and canonical sorted `tcb_paths`) together with `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by production-entrypoint Ban-5 negative-deny tests, failing closed on any unapproved (`None` or `HumanOnly`), tampered, or stale-hash attempt while preserving mandatory non-empty `non_claims`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs, and `0` Octet/Vein findings.

#### Scenario: TCB Cairn with matching hash-bound durable `lattice approvals` record and `HumanWithBan5NegativeDeny` attestation is admitted

r[kiln2.domain_authority.durable_lattice_tcb_approval_gate.accepted]
- GIVEN a Cairn modifying one or more paths in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` (such as `deny.toml`, `verification/vermilion/`, `checks/octet-anti-theater/`, or a frozen `kiln-domain` module) that passes all deterministic verification gates and presents a durable `lattice approvals` / `lattice orchestration approve` record signed by an authorized operator matching the exact non-placeholder `Blake3Hex64::parse_non_placeholder_wire` target digest alongside `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by Ban-5 negative-deny tests
- WHEN `kiln-cli` validates the durable approval binding and `contracts/ouroboros-contracts.ncl` verifies the orchestration approval schema
- THEN the gate MUST accept the hash-bound operator approval, emit a deterministic verdict digest with mandatory non-empty `non_claims`, and permit controlled landing of the audited TCB Cairn.

#### Scenario: Unapproved, `HumanOnly`, placeholder-hash, or stale-hash TCB approval fails closed

r[kiln2.domain_authority.durable_lattice_tcb_approval_gate.rejected]
- GIVEN a Cairn touching any path in `CONSTITUTIONAL_TCB_FILES` or `CONSTITUTIONAL_TCB_PREFIXES` evaluated under `TcbApprovalAttestation::None` or `TcbApprovalAttestation::HumanOnly`, OR accompanied by a durable `lattice approvals` record whose approval target digest is stale, mismatched against the live `candidate_gen` / `cairn_receipt_hash` / `tcb_paths`, or rejected by `Blake3Hex64::parse_non_placeholder_wire`
- WHEN `kiln-cli` evaluates `ouroboros-daemon` or `lattice orchestration approve` resumption
- THEN the gate MUST fail closed (`DaemonCycleOutcome::EscalatedTcbApprovalRequired` or `DaemonCycleOutcome::Rejected`) with empty `land_argv`, `claim_released = true`, and mandatory non-empty `non_claims`, blocking landing until a fresh hash-bound `HumanWithBan5NegativeDeny` approval is recorded.

### Requirement: Scheduled overnight subtractive RSI campaigns with Anti-Goodhart Pareto, mutant, holdout, and double-bootstrap Bao gates

r[kiln2.domain_authority.overnight_subtractive_rsi_campaigns] `kiln2` scheduled idle-compute subtractive RSI campaigns (`workflows/rsi-campaign.ncl` + `kiln2 rsi-gate`, verified by `crates/kiln-conformance`) MUST consume `vein` duplicate/schema-drift findings and `cargo-octet` shift-left findings to auto-propose LOC-reducing, compile-time-hardening Cairns gated strictly on: (1) multi-axis paired Pareto dominance across `>= 3` deterministic seeds (`MIN_PAIRED_SEEDS = 3`) with zero regression on any `RsiMetricsVector` axis (`shipped_prod_loc`, `vein_duplicate_groups`, `eval_p95_micros`, `preserves_wire_bytes`) and strict improvement on at least one axis across all seeds, (2) `100%` mutant kill rate (`REQUIRED_MUTANT_KILL_BPS = 10_000`) and `octet_no_weaker_drift = true`, (3) sealed out-of-band holdout oracle verification bound to a non-placeholder `Blake3Hex64::parse_non_placeholder_wire` Bao root, and (4) Stage-1 == Stage-2 double-bootstrap Bao fixed-point equality (`stage1_bao_root == stage2_bao_root`) with zero Goodharting. Every promoted RSI verdict MUST carry mandatory non-empty `non_claims` and uphold `contracts/ouroboros-contracts.ncl` (`OuroborosWorkflow`), `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates, `#![forbid(unsafe_code)]`, `deny.toml` (`ignore = []` + `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, `mneme check --strict --json`, and Mantle-only builds with zero Nix, Python, or POSIX shell glue.

#### Scenario: Strictly subtractive RSI candidate passing Pareto dominance, 100% mutant kill, sealed holdout Bao root, and Stage-1 == Stage-2 Bao equality is promoted

r[kiln2.domain_authority.overnight_subtractive_rsi_campaigns.accepted]
- GIVEN a scheduled idle-compute subtractive RSI Cairn proposed from `vein` duplicate/drift or `cargo-octet` shift-left findings under `workflows/rsi-campaign.ncl` and `contracts/ouroboros-contracts.ncl`, with non-placeholder `Blake3Hex64::parse_non_placeholder_wire` digests (`trusted_verifier_gen != candidate_gen`), `>= 3` paired deterministic trials showing strict Pareto dominance (`shipped_prod_loc` or `vein_duplicate_groups` strictly reduced across every seed with zero regression on any axis), `octet_no_weaker_drift = true`, `mutant_kill_rate_bps = 10_000`, `sealed_holdout_passed = true` against the frozen out-of-band holdout Bao root, `stage1_bao_root == stage2_bao_root`, `0` CVEs / `0` Octet/Vein findings, and `mneme check --strict --json` passing
- WHEN `kiln2 rsi-gate` and `crates/kiln-conformance` evaluate the campaign candidate
- THEN promotion MUST succeed (`promoted = true`, `ParetoVerdict::StrictlyDominates`) with deterministic `campaign_candidate_id` and `verdict_digest`, mandatory non-empty `non_claims`, and verified workspace ceilings (`<= 8` crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates).

#### Scenario: Goodharting regression, sub-100% mutant kill, weaker Octet drift, holdout failure, or Stage-1 != Stage-2 Bao mismatch fails closed

r[kiln2.domain_authority.overnight_subtractive_rsi_campaigns.rejected]
- GIVEN an overnight RSI candidate that regresses any `RsiMetricsVector` axis on any seed or runs fewer than `3` paired seeds, OR exhibits `mutant_kill_rate_bps < 10_000`, `octet_no_weaker_drift = false`, `sealed_holdout_passed = false`, `stage1_bao_root != stage2_bao_root`, a placeholder/malformed `Blake3Hex64` digest, empty `non_claims`, or a violation of `contracts/ouroboros-contracts.ncl` or `deny.toml` `[bans]`
- WHEN `kiln2 rsi-gate` and `crates/kiln-conformance` evaluate the campaign candidate
- THEN promotion MUST fail closed (`promoted = false`) with explicit rejection reasons and mandatory non-empty `non_claims`, blocking the Goodharted or unverified candidate from landing.

### Requirement: Automated `lattice runs export-incident` to `docs/architecture.mneme` epistemic guards and conformance regression fixtures

r[kiln2.domain_authority.mneme_incident_guard_feedback_loop] `kiln2` (`docs/architecture.mneme` and `crates/kiln-conformance`) MUST automatically ingest failed Lattice workflow runs exported via `lattice runs export-incident` (keyed by non-placeholder `Blake3Hex64::parse_non_placeholder_wire` incident fingerprints) into ratified `docs/architecture.mneme` epistemic guards and synchronized `crates/kiln-conformance` / `lattice sim --all-branches` regression fixtures so every verified failure class is permanently blocked from recurring. Every ingested incident guard MUST preserve `mneme check docs/architecture.mneme --strict --json` (`consistent: true`, `0` diagnostics), emit mandatory non-empty `non_claims`, uphold `<= 8` crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates, `0` CVEs (`deny.toml` `ignore = []` + `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` Octet/Vein findings, and enforce `TcbApprovalAttestation::HumanWithBan5NegativeDeny` backed by Ban-5 negative-deny tests for every update touching `crates/kiln-conformance/` (`CONSTITUTIONAL_TCB_PREFIXES`).

#### Scenario: Exported Lattice incident produces consistent Mneme guard and passing conformance / `lattice sim` regression fixture under valid TCB attestation

r[kiln2.domain_authority.mneme_incident_guard_feedback_loop.accepted]
- GIVEN a failed Lattice workflow run exported via `lattice runs export-incident` with a valid non-placeholder `Blake3Hex64::parse_non_placeholder_wire` incident fingerprint and reproducible failure signature, synthesized into a non-contradictory `docs/architecture.mneme` guard and a paired `crates/kiln-conformance` + `lattice sim --all-branches` negative-DENY regression fixture carrying `TcbApprovalAttestation::HumanWithBan5NegativeDeny` for the `crates/kiln-conformance/` TCB update
- WHEN `mneme check docs/architecture.mneme --strict --json`, `lattice sim --all-branches`, and `cargo test -p kiln-conformance --locked` execute
- THEN `mneme check --strict --json` MUST report `consistent: true` with `0` diagnostics, the regression fixture MUST permanently reject the exported failure class with non-empty `non_claims`, and the `crates/kiln-conformance/` TCB update MUST be admitted under `TcbApprovalAttestation::HumanWithBan5NegativeDeny`.

#### Scenario: Contradictory Mneme guard, placeholder fingerprint, missing regression fixture, or unapproved `crates/kiln-conformance/` TCB edit fails closed

r[kiln2.domain_authority.mneme_incident_guard_feedback_loop.rejected]
- GIVEN an incident export from `lattice runs export-incident` that introduces an inconsistent `docs/architecture.mneme` rule (`consistent: false` or `> 0` diagnostics under `mneme check --strict --json`), carries a synthetic placeholder or malformed `Blake3Hex64` fingerprint, omits a paired `crates/kiln-conformance` / `lattice sim` regression fixture or `non_claims`, OR attempts to update `crates/kiln-conformance/` under `TcbApprovalAttestation::None` or `TcbApprovalAttestation::HumanOnly`
- WHEN `mneme check docs/architecture.mneme --strict --json` or `crates/kiln-conformance` TCB admission evaluates the update
- THEN ingestion and admission MUST fail closed (`HumanApprovalRequired`, `Rejected`, or strict Mneme diagnostic failure) without weakening existing guards or landing unapproved `crates/kiln-conformance/` changes.
