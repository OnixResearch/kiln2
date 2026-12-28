## ADDED Requirements

### Requirement: Bao-verified cached anti-theater pre-commit execution without cold recompilation

r[kiln2.bao_cas.fast_precommit_antitheater] `checks/octet-anti-theater/test.nu`, `scripts/vein_octet_precommit.nu`, and the `antitheater` gate in `workflows/pre-commit.ncl` MUST execute the Rust `kiln-conformance` `octet_anti_theater` verification harness using a deterministic BLAKE3 input fingerprint (covering `Cargo.lock`, `kiln-conformance` anti-theater sources, `checks/octet-anti-theater/allowlist-ratchet.json`, and `rustc` version) and MUST verify any cached prebuilt binary against its recorded 16 KiB Bao digest before running. On cache miss or digest mismatch, the runner MUST rebuild in an isolated `/tmp` `CARGO_TARGET_DIR` with `CARGO_INCREMENTAL=0`, delete the ephemeral build directory on exit, and still enforce all Octet Bans 1-4 fixtures, all 7 shipped crates, and `.cairn/quality-ratchet.json` zero bug-class ceilings with zero `.py`/`.sh` or POSIX shell glue.

#### Scenario: Warm Bao-verified cache executes anti-theater checks without rebuilding Cargo targets

r[kiln2.bao_cas.fast_precommit_antitheater.accepted]
- GIVEN an unchanged `kiln-conformance` anti-theater input fingerprint and a cached `octet_anti_theater` binary matching its recorded 16 KiB Bao digest
- WHEN `nu checks/octet-anti-theater/test.nu` or the `workflows/pre-commit.ncl` `antitheater` gate runs
- THEN the runner MUST verify the Bao digest, execute the cached harness directly against all negative/positive fixtures and all 7 shipped crates with zero cold `cargo test` compilation, and exit `0` when zero violations exist.

#### Scenario: Tampered cached binary or anti-theater violation fails closed

r[kiln2.bao_cas.fast_precommit_antitheater.rejected]
- GIVEN a cached `octet_anti_theater` binary whose bytes diverge from its recorded 16 KiB Bao digest, or a shipped crate violating any of Octet Bans 1-4 (`BAN1_RULE_ID`–`BAN4_RULE_ID`) or `allowlist-ratchet.json`
- WHEN `nu checks/octet-anti-theater/test.nu` executes
- THEN a tampered cache artifact MUST be rejected and never executed (triggering a fail-closed locked rebuild or error) and any Ban 1-4 or quality-ratchet violation MUST exit non-zero and block commit admission.

### Requirement: Live signed 16 KiB Bao `cas-share` and `cas-pull` workflow execution over `/mantle/store`

r[kiln2.bao_cas.live_cas_share_pull_workflow] `workflows/mantle-cas-bao.ncl`, `workflows/ci-verify.ncl`, and `scripts/mantle_shell.nu` MUST execute live 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) content-addressed artifact sharing via direct non-shell `lattice pre-commit cas-share --no-serve --mantle-store --lease-pin --ttl-secs <ttl> --sign --json` and `lattice pre-commit cas-pull --expected-bao-root <bao_root> --require-signed --json` invocations targeting `/mantle/store/`, enforcing Aspen GC lease TTL bounds (`1..=2_592_000` seconds), mandatory non-empty `non_claims`, `nix_invocations_allowed = 0`, and zero forbidden shell-glue executables while passing `lattice lint --strict` and `lattice sim --all-branches`.

#### Scenario: Valid `/mantle/store` Bao object shares, pulls with Ed25519 verification, and passes strict Lattice simulation

r[kiln2.bao_cas.live_cas_share_pull_workflow.accepted]
- GIVEN a valid `kiln2 cas-plan` output with `chunk_bytes = 16384`, canonical `/mantle/store/` prefix, bounded `aspen_lease_ttl_secs` in `1..=2_592_000`, and non-empty `non_claims`
- WHEN `workflows/mantle-cas-bao.ncl` executes `cas-share` and `cas-pull --require-signed` and is validated with `lattice lint workflows/mantle-cas-bao.ncl --strict` and `lattice sim workflows/mantle-cas-bao.ncl --all-branches`
- THEN `cas-share` MUST emit a signed 16 KiB Bao root with Aspen GC lease pinning, `cas-pull` MUST verify the exact expected Bao root and signature, and strict lint and all-branch simulation MUST exit `0`.

#### Scenario: Unsigned pull, Bao root mismatch, `/nix/store/` path, or shell glue fails closed

r[kiln2.bao_cas.live_cas_share_pull_workflow.rejected]
- GIVEN a `workflows/mantle-cas-bao.ncl` execution or workflow edit specifying an unsigned pull (`--allow-unsigned-pull`), mismatched `--expected-bao-root`, `/nix/store/` store prefix, out-of-range lease TTL (`0` or `> 2_592_000`), or forbidden shell-glue binary (`sh`, `bash`, `python3`)
- WHEN `kiln2 cas-plan`, `lattice pre-commit cas-pull --require-signed`, or `kiln-conformance` workflow verification runs
- THEN transfer and workflow admission MUST fail closed with non-zero exit without ingesting unverified bytes into `/mantle/store/`.
