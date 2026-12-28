## Context

Both `kiln-forge-github` and `kiln-forge-radicle` wrap `ConsumeOnceReplayLedger` and `Option<ReplayReceipt>` in identical structs with duplicated `consumed_count()` and `is_empty()` methods.

## Decisions

### Decision: Share a thin replay guard wrapper while preserving domain namespace separation

**Choice:** Keep `ReplayNamespace::GithubWebhookDelivery` and `ReplayNamespace::RadicleCobEvent` strictly distinct at the type/constructor boundary while delegating common ledger bookkeeping (`consumed_count`, `is_empty`, `last_receipt`) to a shared helper.

**Rationale:** Preserves domain separation against cross-forge replay confusion while strictly reducing shipped production LOC and eliminating Vein `algo-equiv` and `type-shape-clone` diagnostics.

## Risks / Trade-offs

- Must preserve domain-separated nonce namespaces so a GitHub webhook delivery ID can never collide with a Radicle COB event OID.
