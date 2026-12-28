## ADDED Requirements

### Requirement: Shared forge replay guard with strict namespace isolation

r[kiln2.domain_authority.forge_replay_consolidation] `kiln-forge-github` and `kiln-forge-radicle` MUST share replay-ledger bookkeeping without duplicating `consumed_count`/`is_empty` wrapper logic while enforcing strict namespace separation between `ReplayNamespace::GithubWebhookDelivery` and `ReplayNamespace::RadicleCobEvent` so identical nonce strings in different forge namespaces never collide or bypass consume-once rejection.

#### Scenario: Consolidated forge replay guards preserve namespace isolation and eliminate Vein clone seams

r[kiln2.domain_authority.forge_replay_consolidation.accepted]
- GIVEN a GitHub webhook delivery ID and a Radicle COB event OID sharing the same nonce text processed by their respective forge replay guards
- WHEN both guards admit their first delivery and reject duplicate replays
- THEN both forge replay suites MUST pass with zero `vein/algo-equiv` or `vein/type-shape-clone` diagnostics between `crates/kiln-forge-github/src/replay.rs` and `crates/kiln-forge-radicle/src/replay.rs`.

#### Scenario: Duplicate delivery or conflicting payload replay in either forge fails closed

r[kiln2.domain_authority.forge_replay_consolidation.rejected]
- GIVEN a repeated delivery ID or conflicting payload hash submitted to either forge replay guard
- WHEN replay admission runs
- THEN the guard MUST fail closed with a typed replay error without advancing the receipt state.
