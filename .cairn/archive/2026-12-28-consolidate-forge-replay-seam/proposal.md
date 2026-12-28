## Why

`cargo-octet seams` identifies `GithubWebhookReplayGuard` and `RadicleEventReplayGuard` as exact structural type-shape clones with algorithmically equivalent `consumed_count` and `is_empty` wrappers. Consolidating them onto a shared pure `#![no_std]` domain replay guard eliminates cross-forge duplication and reduces shipped production Rust LOC for Pareto-dominating RSI promotion.

## What Changes

- Introduce a shared domain replay guard wrapper in `crates/kiln-domain/src/authority.rs` parameterized by `ReplayNamespace`.
- Delegate `crates/kiln-forge-github/src/replay.rs` and `crates/kiln-forge-radicle/src/replay.rs` to the shared replay guard without altering public API or replay receipts.
- Eliminate the `vein/type-shape-clone` and `vein/algo-equiv` findings between the two forge replay modules.

## Impact

- **Files**: `crates/kiln-forge-github/src/replay.rs`, `crates/kiln-forge-radicle/src/replay.rs`
- **Testing**: `cargo test -p kiln-forge-github -p kiln-forge-radicle --locked`, `nu scripts/vein_octet_precommit.nu all`, `kiln2 rsi-gate`
