## Phase 1: Replay Seam Consolidation

- [ ] [serial] Consolidate duplicated forge replay guard bookkeeping across `crates/kiln-forge-github/src/replay.rs` and `crates/kiln-forge-radicle/src/replay.rs` while preserving distinct `ReplayNamespace` domains linked to r[kiln2.domain_authority.forge_replay_consolidation].
- [ ] [serial] Verify zero `vein/algo-equiv` and `vein/type-shape-clone` diagnostics between the two forge replay modules, confirm strict shipped-LOC reduction via `kiln2 rsi-gate`, and land via `cairn land consolidate-forge-replay-seam --today --execute` linked to r[kiln2.domain_authority.forge_replay_consolidation].
