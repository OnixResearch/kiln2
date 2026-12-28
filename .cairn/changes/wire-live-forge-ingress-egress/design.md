## Context

`OnixResearch/kiln2` enforces a strict single-writer forge translation model across its 8-crate ceiling (`MAX_WORKSPACE_CRATES = 8`, `MAX_PROD_RUST_LOC = 12_000`). Both `crates/kiln-forge-github` and `crates/kiln-forge-radicle` sit outside the 4/7 pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) yet remain stateless, deterministic translators performing zero local database persistence, zero `std::os::unix` calls, and zero `unsafe` code (`#![forbid(unsafe_code)]`). After `consolidate-forge-replay-seam` unified both replay guards via `kiln_domain::define_scoped_replay_guard!` with disjoint `ReplayNamespace::GithubWebhookDelivery` and `ReplayNamespace::RadicleCobEvent` namespaces, both crates are ready to bind live ingress framing and single-writer egress dispatch envelopes over `bounded-http-core` and capability-gated `rad` command plans.

## Decisions

### Decision: Construct all GitHub egress HTTP requests exclusively through `bounded-http-core::CanonicalRequest`

**Choice:** Extend `crates/kiln-forge-github/src/egress.rs` to project `GithubCommitStatusEgress` and `GithubCheckRunEgress` into validated `bounded_http_core::CanonicalRequest` envelopes using `CanonicalUrl::parse_https`, `DestinationProfile` pinned to `api.github.com:443` with `AddressPolicy::public_only()`, `TlsProfile` pinned to `TlsVersion::Tls13`, `RedirectProfile::deny()`, bounded `ResourceLimits` and `DeadlineProfile`, `SecretHeader` for bearer credentials (never placed in `PublicHeader`), and `IdempotencyIdentity` derived from `MergeGateVerdict::gate_digest`, exposing a thin typed transport trait whose live execution lives at the `kiln-cli` I/O edge.

**Rationale:** Eliminates any need for `reqwest` or `openssl-sys` (both forbidden by `kiln-conformance` and `deny.toml` zero-CVE/zero-ignore policy), prevents SSRF, redirect leakage, and credential exposure in public logs, and allows deterministic unit and differential shadow testing of every outbound GitHub request without live network calls.

### Decision: Gate every live Radicle mutation egress plan on a minted `AuthorizedPublicationReceipt` with direct non-shell argvs

**Choice:** Extend `crates/kiln-forge-radicle/src/publication.rs` so live egress plan builders accept `&AuthorizedPublicationReceipt` (non-deserializable, minted solely by `OperatorPublicationGuard::authorize`) paired with its matching `RadicleMutationCommand` and emit a deterministic, secret-screened direct executable argv targeting `rad` (never `sh`/`bash`/`python`, never `git2` or `libpijul`), verifying `authorization_digest` binding before emission. Extend `crates/kiln-forge-radicle/src/ingress.rs` with bounded NDJSON/framed stream ingestion delegating strictly to `translate_radicle_json_once`.

**Rationale:** Makes bypassing operator authority unrepresentable at the type boundary (`AuthorizedPublicationReceipt` cannot be deserialized from untrusted wire payloads), satisfies the Rising-Tide zero-shell-glue mandate and zero-legacy-crate ceiling (`git2`/`libpijul` forbidden), and preserves strict consume-once replay isolation in `RadicleEventReplayGuard` without introducing Vein clone seams against `kiln-forge-github`.

### Decision: Enforce deterministic error redaction and shared replay-seam hygiene across both forge crates

**Choice:** Keep all `GithubForgeError` and `RadicleForgeError` variants free of raw secret tokens or webhook credentials, preserve `define_scoped_replay_guard!` delegation in both `replay.rs` files without duplicating bookkeeping methods, and require `cairn land wire-live-forge-ingress-egress --today --execute` archival after `ouroboros/cairn-wire-live-forge-ingress-egress` verification under the previous-generation verifier law (`candidate_gen != trusted_verifier_gen`) with zero TCB path modifications.

**Rationale:** Prevents secret exfiltration through error diagnostics, guarantees zero `vein/algo-equiv` or `vein/type-shape-clone` regressions under `nu scripts/vein_octet_precommit.nu all`, and maintains full No-Cairn-No-Land constitutional compliance.

## Risks / Trade-offs

- **GitHub API endpoint pinning vs. GitHub Enterprise hosts:** Defaulting `DestinationProfile` to `api.github.com:443` fails closed against private/loopback SSRF targets; if an operator targets an alternate HTTPS API host, it must be explicitly allowlisted via a validated `HostPattern::exact` policy rather than relaxing `AddressPolicy::public_only()` or `TlsVersion::Tls13`.
- **Radicle CLI version drift:** Emitting direct `rad` argvs avoids `git2`/`libpijul` C/FFI supply-chain risk and shell-glue violations, but requires conformance tests pinning every `RadicleMutationCommand` variant's flag layout against the Mantle-pinned `rad` binary.
- **Production LOC budget:** Both forge crates must stay compact so workspace-wide production Rust remains strictly `<= 12_000` LOC under `kiln-conformance::count_workspace_production_loc`.
