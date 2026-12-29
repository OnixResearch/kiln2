## Why

`crates/kiln-domain/src/merge_train.rs` and `workflows/ci-verify.ncl` currently re-execute the full workspace test, clippy, and verification matrix on every candidate in a speculative batched merge train even when unchanged crates or checks already carry a 16 KiB Bao-verified, Ed25519-signed `Valence` + `lattice pre-commit proof-attest` proof bundle bound to exact BLAKE3 subtree digests. Meanwhile, `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` verify single-artifact Bao envelopes without wiring fleet-wide Mantle Rust content-addressed build-artifact sharing (`mantle-rust-cache` plus Iroh P2P `mantle share` / `mantle pull` targeting `/mantle/store/`), leaving parallel factory hosts to duplicate cold Rust builds across the fleet.

Extending `kiln-domain::merge_train` and `workflows/ci-verify.ncl` with fail-closed proof-carrying merge short-circuiting and wiring fleet-wide Mantle Rust CA sharing across `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` (all bound to `contracts/ouroboros-contracts.ncl`) dramatically cuts redundant CI and merge-train latency while strictly preserving every `kiln2` constitutional invariant: `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates, `#![no_std]` + `alloc` on `kiln-domain` and `kiln-aspen-actors`, `#![forbid(unsafe_code)]`, `Blake3Hex64::parse_non_placeholder_wire`, `TcbApprovalAttestation::HumanWithBan5NegativeDeny` for frozen `crates/kiln-domain/src/merge_train.rs`, `nix_invocations_allowed = 0` (Mantle-only), `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, zero Python/POSIX shell glue, zero hardcoded host paths, and mandatory non-empty `non_claims`.

## What Changes

- Extend `crates/kiln-domain/src/merge_train.rs` (preserving `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, and `--pure-core`, governed by `TcbApprovalAttestation::HumanWithBan5NegativeDeny` as a frozen `CONSTITUTIONAL_TCB_FILES` module) to admit 16 KiB Bao-verified (`BAO_CHUNK_BYTES = 16_384`), Ed25519-signed `Valence` + `lattice pre-commit proof-attest` proof bundles keyed to exact non-placeholder BLAKE3 subtree digests validated by `Blake3Hex64::parse_non_placeholder_wire`.
- Verify every submitted proof bundle fail closed in `kiln-domain::merge_train` against `PinnedTrustRoot`, `RevocationPolicyGuard` (`RevocationSnapshot`), exact subtree/check digest equality, and non-empty `non_claims`, short-circuiting ONLY already-proven crates/checks in speculative batched merge trains while keeping Ban 5 `SECURITY_GATE_FILES` negative-DENY checks, Lean `STRICT_LEAN_AXIOMS` checks, and `octet_seams_passed` non-bypassable.
- Update `workflows/ci-verify.ncl` (bound to `contracts/ouroboros-contracts.ncl`) to consume and verify `Valence` + `lattice pre-commit proof-attest` 16 KiB Bao proof bundles for speculative merge-train short-circuiting with fail-closed fallback to full check execution on any digest, signature, trust-root, or revocation mismatch.
- Wire fleet-wide Mantle Rust CA sharing (`mantle-rust-cache` + Iroh P2P `mantle share` / `mantle pull` targeting `/mantle/store/`) across `workflows/mantle-cas-bao.ncl` and `workflows/ouroboros-bootstrap.ncl` (both bound to `contracts/ouroboros-contracts.ncl`), enforcing `nix_invocations_allowed = 0`, bounded Aspen Bao/CAS lease pinning (`1..=2_592_000` seconds via `molten-retention-core`), `0` CVEs / `0` `deny.toml` ignores, zero shell glue, and mandatory non-empty `non_claims`.

## Impact

- **Files**: `crates/kiln-domain/src/merge_train.rs`, `crates/kiln-domain/src/lib.rs`, `workflows/ci-verify.ncl`, `workflows/mantle-cas-bao.ncl`, `workflows/ouroboros-bootstrap.ncl` (with Ban 5 `NegativeDenyReceipt` and `TcbApprovalAttestation::HumanWithBan5NegativeDeny` required for touching frozen `crates/kiln-domain/src/merge_train.rs`).
- **Invariants & Testing**:
  - `cargo check -p kiln-domain -p kiln-aspen-actors --no-default-features --locked` (`#![no_std]` + `alloc` proof)
  - `cargo test -p kiln-domain -p kiln-conformance --locked` (including Ban 5 production-entrypoint negative-DENY tests on `kiln-domain::merge_train`)
  - `cargo clippy -p kiln-domain --all-targets --locked -- -D warnings`
  - `cargo-octet guard --pure-core` (`0` findings across all 4/7 pure-core crates)
  - `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `deny.toml` `ignore = []`, `ed25519-dalek >= 3.0.0`, `curve25519-dalek >= 5.0.0`)
  - `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` (`0` findings)
  - `lattice pre-commit nickel-check --eval`, `lattice lint workflows/ci-verify.ncl --strict`, `lattice lint workflows/mantle-cas-bao.ncl --strict`, `lattice lint workflows/ouroboros-bootstrap.ncl --strict`, `lattice sim --all-branches` on all three workflows
  - `rustfmt --edition 2024 --check crates/kiln-domain/src/*.rs` and `nu scripts/vein_octet_precommit.nu all`
