## Context

`OnixResearch/kiln2` enforces a zero-Nix, zero-POSIX/Python shift-left pipeline orchestrated by Lattice (`workflows/pre-commit.ncl`) and pure Nushell scripts (`scripts/vein_octet_precommit.nu`, `scripts/mantle_shell.nu`, `checks/octet-anti-theater/test.nu`). While `kiln-domain::bao_cas` and `kiln2 cas-plan` already specify 16 KiB Bao chunk geometry (`BAO_CHUNK_BYTES = 16_384`), `/mantle/store/` prefix validation, and bounded Aspen GC lease-pinning TTLs (`DEFAULT_ASPEN_LEASE_TTL_SECS = 86_400`, `MAX_ASPEN_LEASE_TTL_SECS = 2_592_000`), two operational gaps remain:

1. `checks/octet-anti-theater/test.nu` recompiles `kiln-conformance`'s `octet_anti_theater` harness into a throwaway `/tmp/kiln2-at-XXXXXX` directory on every commit, discarding compiled artifacts immediately.
2. `workflows/mantle-cas-bao.ncl` validates `kiln2 cas-plan` JSON output (`chunk_bytes = 16384`) without exercising live `lattice pre-commit cas-share` and `cas-pull` verified-streaming transfers against Mantle CAS.

## Decisions

### Decision: Fingerprint anti-theater inputs and execute Bao-verified cached harness binaries

**Choice:** Compute a deterministic BLAKE3 cache key inside `checks/octet-anti-theater/test.nu` over `Cargo.lock`, `crates/kiln-conformance/Cargo.toml`, `crates/kiln-conformance/src/{anti_theater,rust_lexer,types,lib}.rs`, `crates/kiln-conformance/tests/octet_anti_theater.rs`, and `checks/octet-anti-theater/allowlist-ratchet.json`, plus `rustc --version`. On a cache hit, verify the cached harness binary against its recorded 16 KiB Bao root before executing it directly against the workspace; on any cache miss or verification failure, rebuild in an isolated ephemeral `/tmp` `CARGO_TARGET_DIR` with `CARGO_INCREMENTAL=0`, delete the build directory on exit, and store the fresh Bao-hashed binary into the cache.

**Rationale:** Eliminates redundant recompilation during normal `crates/` edits while guaranteeing that any edit to the anti-theater scanner, fixtures, allowlist ratchet, or toolchain invalidates the cache immediately and never skips scanning the live staged/working-tree Rust files.

### Decision: Bind `workflows/mantle-cas-bao.ncl` to live signed `cas-share` and `cas-pull` DAG nodes

**Choice:** Extend `workflows/mantle-cas-bao.ncl` with direct non-shell Lattice nodes invoking `lattice pre-commit cas-share --no-serve --mantle-store --lease-pin --ttl-secs <ttl> --sign --json` followed by `lattice pre-commit cas-pull --expected-bao-root <bao_root> --require-signed --json`, gated by `kiln2 cas-plan` geometry validation (`chunk_bytes == 16384`, `/mantle/store/` prefix, `1 <= ttl_secs <= 2_592_000`) and non-empty `non_claims`.

**Rationale:** Closes the gap between pure `#![no_std]` Bao planning and live Mantle CA store sharing across devshells and CI runners without introducing `nix`, `bash`, `sh`, or `python` glue, and preserves strict `lattice lint --strict` and `lattice sim --all-branches` determinism.

## Risks / Trade-offs

- **Stale cache risk**: A broken input fingerprint could execute an outdated anti-theater binary. Mitigation: include `Cargo.lock`, all `kiln-conformance` anti-theater sources, `allowlist-ratchet.json`, and `rustc -vV` in the cache key, verify the binary's Bao root before every execution, and always pass `--locked` on rebuilds.
- **Disk growth in `/tmp` or cache directories**: Persisting cached binaries could accumulate stale builds. Mitigation: retain only the active key plus bounded LRU eviction and unconditionally remove ephemeral Cargo build trees on script exit.
- **Unsigned or non-Mantle CAS sources**: Allowing `--allow-unsigned-pull` or `/nix/store/` paths in pre-commit/CI workflows would violate `bao-cas` invariants. Mitigation: fail closed unless `--require-signed` and `/mantle/store/` are enforced and explicit `non_claims` are emitted.
