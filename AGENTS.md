# Agent Notes (`OnixResearch/kiln2`)

`kiln2` is the clean, thin SDLC Domain Authority & Projection Layer built directly over **Aspen** (state, Multi-Raft consensus, Preserves dataspace, capability authority, WASM policy) and **Lattice** (durable execution, `rising` multi-host promotion, epoch-fenced reconnect, Valence gates, shift-left pre-commit hygiene).

## Architecture Invariants (Enforced by `kiln-conformance`)
- **8-crate hard ceiling:** `kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`, `kiln-forge-github`, `kiln-forge-radicle`, `kiln-cli`, `kiln-conformance`.
- **Zero legacy state/runtime duplication:** No `rusqlite`, no `openssl-sys`, no custom Raft loop, no custom polling loops, no custom HTTP client stacks outside `bounded-http-core`.
- **Pure `#![no_std]` kernels:** `kiln-domain` and `kiln-aspen-actors` build under `--no-default-features`, forbid `unsafe_code`, and enforce deterministic `clippy.toml` disallows.
- **Zero bug-class suppressions:** Zero `#[allow(clippy::unwrap_used|expect_used|panic|indexing_slicing|...)]`, zero panicking `.split_at(`, zero `.py`/`.sh` files, zero `std::os::unix` imports.
- **Supply-chain floor:** `deny.toml` has **zero** ignored advisories.

## VCS: Pijul Canonical + 1-Way Git Mirror
- **Canonical VCS:** Pijul (`.pijul/`). Record changes with `pijul record`.
- **1-Way Git Mirror:** `.git/` is synced strictly one-way from recorded Pijul changes via:
  ```nu
  nu scripts/pijul-git-mirror.nu
  ```
- Never commit directly to Git without recording in Pijul first. Never push to any remote without explicit operator authorization.

## Mantle DevShell & CA Store
- Validate zero-Nix developer shell (zero `nix` binary invocations):
  ```nu
  nu scripts/mantle_shell.nu --check
  ```
- Run workspace commands inside the Mantle DevShell (optional `--with-ca-wrapper` enables `mantle-rustc-wrapper` against `MANTLE_RUST_CACHE_CAS_URL=http://127.0.0.1:7780`):
  ```nu
  nu scripts/mantle_shell.nu --exec cargo test --workspace --locked
  ```
- Isolate Rust build artifacts to temporary storage (`CARGO_TARGET_DIR=/tmp/kiln2-... CARGO_INCREMENTAL=0 TMPDIR=/tmp`) and remove `/tmp/kiln2-...` on exit.

## Lattice Pre-Commit Hygiene
- Installed via `lattice pre-commit --install` using `workflows/pre-commit.ncl` and `workflows/pre-commit-prelude.ncl`.
- Run manually before recording/mirroring:
  ```nu
  lattice pre-commit --no-daemon
  ```
