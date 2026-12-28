## Why

`workflows/pre-commit.ncl` currently invokes `checks/octet-anti-theater/test.nu`, which allocates an ephemeral `/tmp/kiln2-at-XXXXXX` target directory and cold-compiles `cargo test -p kiln-conformance --test octet_anti_theater --locked` from scratch on every staged Rust edit. That cold compilation adds tens of seconds to the commit loop and discourages tight shift-left iteration, while `workflows/mantle-cas-bao.ncl` only exercises offline `kiln2 cas-plan` planning rather than live 16 KiB Bao-verified `lattice pre-commit cas-share` and `cas-pull` transfers over `/mantle/store`.

Accelerating the anti-theater pre-commit gate with Bao-verified content-addressed caching and wiring live `cas-share`/`cas-pull` execution into the Mantle CAS workflow delivers sub-second cached pre-commit checks without weakening Octet Bans 1-4, zero-Nix Mantle purity, or Ed25519-signed artifact verification.

## What Changes

- Replace cold per-commit recompilation in `checks/octet-anti-theater/test.nu` with a deterministic, input-fingerprinted cache lookup and Bao-verified prebuilt test binary execution backed by `/mantle/store` or isolated `/tmp` cache storage (`CARGO_INCREMENTAL=0`), falling back fail-closed to a locked rebuild on cache miss or digest mismatch.
- Keep `workflows/pre-commit.ncl` (`antitheater` gate) and `scripts/vein_octet_precommit.nu` enforcing all four Octet anti-theater bans (`BAN1_RULE_ID`–`BAN4_RULE_ID`), all negative/positive fixtures, all 7 shipped `kiln2` crates, and `.cairn/quality-ratchet.json` zero bug-class `#[allow]` ceilings with zero `.py`/`.sh` glue.
- Upgrade `workflows/mantle-cas-bao.ncl` and `scripts/mantle_shell.nu` to run live 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) `lattice pre-commit cas-share --no-serve --mantle-store --lease-pin --ttl-secs <ttl> --sign --json` and `lattice pre-commit cas-pull --expected-bao-root <bao_root> --require-signed --json` steps with explicit `non_claims` and bounded Aspen GC lease TTLs (`1..=2_592_000` seconds).
- Add CI cache-warming and Bao digest verification hooks in `workflows/ci-verify.ncl` while upholding `<= 8` workspace crates, `<= 12_000` shipped prod LOC, 0 CVEs / 0 `deny.toml` ignores, and `nix_invocations_allowed = 0`.

## Impact

- **Files**: `checks/octet-anti-theater/test.nu`, `checks/octet-anti-theater/allowlist-ratchet.json`, `workflows/pre-commit.ncl`, `workflows/mantle-cas-bao.ncl`, `workflows/ci-verify.ncl`, `scripts/vein_octet_precommit.nu`, `scripts/mantle_shell.nu`
- **Testing**: `nu checks/octet-anti-theater/test.nu`, `nu scripts/vein_octet_precommit.nu all`, `nu scripts/mantle_shell.nu --check`, `lattice lint workflows/pre-commit.ncl --strict`, `lattice lint workflows/mantle-cas-bao.ncl --strict`, `lattice lint workflows/ci-verify.ncl --strict`, `lattice sim workflows/mantle-cas-bao.ncl --all-branches`, `cargo test -p kiln-conformance --test octet_anti_theater --test bao_cas_and_cairn --test repo_invariants --locked`
