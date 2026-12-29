## ADDED Requirements

### Requirement: Proof-carrying speculative merge-train short-circuiting with fail-closed 16 KiB Bao + Ed25519 verification

r[kiln2.bao_cas.proof_carrying_merge_short_circuit] `crates/kiln-domain/src/merge_train.rs` and `workflows/ci-verify.ncl` (bound to `contracts/ouroboros-contracts.ncl`) MUST admit 16 KiB Bao-verified (`BAO_CHUNK_BYTES = 16_384`), Ed25519-signed `Valence` + `lattice pre-commit proof-attest` proof bundles keyed to exact non-placeholder BLAKE3 subtree digests (`Blake3Hex64::parse_non_placeholder_wire`) to short-circuit already-proven crates and checks in speculative batched merge trains. Every proof bundle MUST verify fail closed against an out-of-band `PinnedTrustRoot` (`ed25519-dalek >= 3.0.0`) and `RevocationPolicyGuard` (`RevocationSnapshot`), MUST preserve non-bypassable Ban 5 `SECURITY_GATE_FILES` negative-DENY and `STRICT_LEAN_AXIOMS` checks, MUST emit mandatory non-empty `non_claims`, and MUST enforce `TcbApprovalAttestation::HumanWithBan5NegativeDeny` for any edit touching frozen `crates/kiln-domain/src/merge_train.rs` (`CONSTITUTIONAL_TCB_FILES`). Implementation MUST uphold `#![no_std]` + `alloc` on `kiln-domain`/`kiln-aspen-actors`, `--pure-core` on 4/7 crates, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, Mantle-only builds, zero Python/POSIX shell glue, and zero hardcoded host paths.

#### Scenario: Verified 16 KiB Bao + Ed25519 proof bundle short-circuits proven crates in a speculative merge train

r[kiln2.bao_cas.proof_carrying_merge_short_circuit.accepted]
- GIVEN a speculative merge-train candidate carrying a 16 KiB Bao-verified, Ed25519-signed `Valence` + `lattice pre-commit proof-attest` proof bundle whose non-placeholder BLAKE3 subtree digest (`Blake3Hex64::parse_non_placeholder_wire`) exactly matches the candidate's unchanged crate/check inputs under an unrevoked `PinnedTrustRoot`, with `TcbApprovalAttestation::HumanWithBan5NegativeDeny` attested for any edit to `crates/kiln-domain/src/merge_train.rs`
- WHEN `kiln-domain::merge_train` evaluates short-circuit admission under `cargo check -p kiln-domain --no-default-features --locked` and `workflows/ci-verify.ncl` runs under `lattice lint --strict`
- THEN proven crates and checks MUST be short-circuited deterministically with a content-addressed BLAKE3 verdict carrying mandatory non-empty `non_claims`, while untouched Ban 5 and Lean axiom gates remain enforced and `cargo-octet guard --pure-core` exits with `0` findings.

#### Scenario: Subtree digest, placeholder digest, trust-root, revocation, or TCB-freeze mismatch fails closed

r[kiln2.bao_cas.proof_carrying_merge_short_circuit.rejected]
- GIVEN a merge-train proof bundle with a mismatched subtree BLAKE3 digest, a synthetic repeated-hex placeholder digest, a tampered 16 KiB Bao root, an invalid Ed25519 signature, an untrusted or weak `PinnedTrustRoot`, a revoked signer key in `RevocationSnapshot`, a stale revocation view, or an edit to `crates/kiln-domain/src/merge_train.rs` lacking `TcbApprovalAttestation::HumanWithBan5NegativeDeny`
- WHEN `kiln-domain::merge_train` or `workflows/ci-verify.ncl` evaluates proof-bundle admission
- THEN short-circuit admission MUST fail closed with a typed denial (refusing to skip any unverified crate or check and refusing TCB merge without `HumanWithBan5NegativeDeny`), emitting mandatory non-empty `non_claims`.

### Requirement: Fleet-wide Mantle Rust CA sharing over Iroh P2P with bounded Bao/CAS lease pinning

r[kiln2.bao_cas.fleet_mantle_rust_ca_sharing] `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` (both bound to `contracts/ouroboros-contracts.ncl`) MUST wire fleet-wide Mantle Rust content-addressed sharing (`mantle-rust-cache` combined with Iroh P2P `mantle share` and `mantle pull` targeting canonical `/mantle/store/` paths) with 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) root verification, non-placeholder BLAKE3 digests (`Blake3Hex64::parse_non_placeholder_wire` / `NonPlaceholderHex64`), bounded Aspen Bao/CAS lease pinning (`1..=2_592_000` seconds via `molten-retention-core`), and mandatory non-empty `non_claims`. Every workflow and supporting manifest MUST guarantee `nix_invocations_allowed = 0`, zero `/nix/store/` paths, zero hardcoded host paths, zero Python/POSIX shell glue, `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, and `0` Octet/Vein findings.

#### Scenario: Contract-bound workflows share and pull 16 KiB Bao-verified Mantle Rust CA artifacts over Iroh P2P with bounded leases

r[kiln2.bao_cas.fleet_mantle_rust_ca_sharing.accepted]
- GIVEN `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` bound to `contracts/ouroboros-contracts.ncl` configuring `mantle-rust-cache` and Iroh P2P `mantle share` / `mantle pull` targeting `/mantle/store/` with a valid 16 KiB Bao root, non-placeholder BLAKE3 digest, bounded Aspen lease TTL (`1..=2_592_000` seconds), `nix_invocations_allowed = 0`, and non-empty `non_claims`
- WHEN `lattice pre-commit nickel-check --eval`, `lattice lint --strict`, `lattice sim --all-branches`, `cargo deny check advisories`, and `cargo deny check bans` run
- THEN both workflows MUST validate and simulate cleanly with `0` Nix invocations, `0` CVEs, `0` `deny.toml` ignores, `0` Octet/Vein findings, and verified `/mantle/store/` CA sharing envelopes.

#### Scenario: Nix invocation, non-Mantle store path, unbounded lease TTL, placeholder digest, or shell glue fails closed

r[kiln2.bao_cas.fleet_mantle_rust_ca_sharing.rejected]
- GIVEN a workflow command in `workflows/mantle-cas-bao.ncl` or `workflows/ouroboros-bootstrap.ncl` that invokes Nix (`nix_invocations_allowed > 0`), targets `/nix/store/` or a hardcoded host path, supplies a synthetic repeated-hex placeholder digest, requests an Aspen Bao/CAS lease TTL of `0` or exceeding `2_592_000` seconds, introduces an ignored CVE in `deny.toml`, or invokes forbidden Python/POSIX shell glue
- WHEN `contracts/ouroboros-contracts.ncl`, `lattice lint --strict`, `kiln-domain::bao_cas`, or `cargo deny` evaluates the workflow and workspace
- THEN evaluation MUST fail closed rejecting the offending workflow, store path, lease TTL, or advisory violation before any artifact pull or bootstrap promotion occurs.
