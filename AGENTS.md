# Agent Notes (`OnixResearch/kiln2`)

`kiln2` is the clean, **Mantle-native** SDLC Domain Authority & Projection Layer built directly over **Aspen** (state, Multi-Raft consensus, Preserves dataspace, capability authority, WASM policy), **Lattice** (durable execution, Rising-Tide multi-host promotion, epoch-fenced reconnect, shift-left pre-commit hygiene), and product-neutral `#![no_std]` OnixResearch kernels (`durable-authority-state`, `choregraph/execution-graph-core`, `host-control-core`, `artifact`, `bounded-http-core`, `content-identity-core`, `secret-screen-core`, `differential-execution-core`).

## Architecture & Rising-Tide Invariants (Enforced by `kiln-conformance`)
- **8-crate hard ceiling:** `kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`, `kiln-forge-github`, `kiln-forge-radicle`, `kiln-cli`, `kiln-conformance`.
- **Mantle-native (Zero Nix):** Zero `flake.nix`, zero `flake.lock`, zero `nix` binary invocations. Canonical store prefix is `/mantle/store` declared in `mantle.ncl`, `mantle-project.ncl`, `mantle.lock`, and `mantle.devshell.ncl`.
- **Rising-Tide Mandate (non-bypassable):**
  - Strict non-substitutable provenance classes (`fresh_physical_host`, `deterministic_chaoscontrol_vm`, `hermetic_local_vm`, `cassette_replay`).
  - Mandatory explicit non-empty `non_claims` on all evidence envelopes and check targets.
  - Zero shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`).
  - `min_distinct_physical_hosts >= 2` for fleet multi-host promotions, bound to `host-control-core` endpoints.
- **Zero legacy duplication:** No `rusqlite`, no `openssl-sys`, no `git2`, no `libpijul`, no `serde_yaml`, no custom Raft loop, no custom HTTP client stacks outside `bounded-http-core`.
- **Pure `#![no_std]` kernels:** `kiln-domain` and `kiln-aspen-actors` build under `--no-default-features`, forbid `unsafe_code`, and enforce deterministic `clippy.toml` disallows.
- **Zero bug-class suppressions & zero CVEs:** Zero `#[allow(clippy::...)]`, zero `.split_at(`, zero `.py`/`.sh` files, zero `std::os::unix`, zero `ssh://` lockfile URLs, and `deny.toml` `ignore = []`.

## VCS: Pijul Canonical + 1-Way Git Mirror
- **Canonical VCS:** Pijul (`.pijul/`). Record changes with `pijul record`.
- **1-Way Git Mirror:** `.git/` is synced strictly one-way from recorded Pijul changes via:
  ```nu
  nu scripts/pijul-git-mirror.nu
  ```
- Never commit directly to Git without recording in Pijul first. Never push to any remote without explicit operator authorization.

## Mantle DevShell & CA Store
- Validate zero-Nix Mantle DevShell:
  ```nu
  nu scripts/mantle_shell.nu --check
  ```
- Run workspace commands inside the Mantle DevShell (`--with-ca-wrapper` enables `mantle-rustc-wrapper` against `MANTLE_RUST_CACHE_CAS_URL=http://127.0.0.1:7780`):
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
