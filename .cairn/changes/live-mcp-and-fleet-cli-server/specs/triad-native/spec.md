## ADDED Requirements

### Requirement: Live JSON-RPC 2.0 MCP server with capability-gated Aspen dispatch

r[kiln2.triad_native.live_mcp_jsonrpc_server] `crates/kiln-cli` MUST expose a live JSON-RPC 2.0 MCP server (`kiln2 mcp-serve`) whose `tools/list` surface matches `describe_mcp_surface()` without duplication, serving all 11 read-only projection/gate tools without mutating cluster state and requiring a valid, domain-isolated Aspen capability token plus exact `(group_id, profile, generation, group_binding_ref)` partition routing before dispatching any mutating `SdlcCommand`. All MCP request parsing MUST enforce `#[serde(deny_unknown_fields)]`, bounded frame sizes, `secret-screen-core` screening, `#![forbid(unsafe_code)]`, zero `std::os::unix`, and strict I/O isolation so all four pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) remain I/O-free.

#### Scenario: Read-only MCP tool call and capability-authorized Aspen mutation succeed deterministically

r[kiln2.triad_native.live_mcp_jsonrpc_server.accepted]
- GIVEN a live `kiln2 mcp-serve` session receiving a valid JSON-RPC 2.0 `tools/list` request, a read-only `kiln2_status` or `kiln2_triad_status` invocation, and a mutating claim/drain command carrying a valid same-domain Aspen capability token and matching partition binding
- WHEN `mcp-serve` validates and dispatches each request
- THEN `tools/list` MUST enumerate the exact canonical descriptor set, read-only tools MUST return deterministic JSON projections without mutating state, and authorized mutations MUST emit a Preserves-packed `SdlcCommand` frame tagged with the matching `(group_id, profile, generation, group_binding_ref)`.

#### Scenario: Unknown field, missing or cross-domain capability token, secret leak, or oversized frame fails closed

r[kiln2.triad_native.live_mcp_jsonrpc_server.rejected]
- GIVEN an MCP JSON-RPC 2.0 request carrying an unknown tool name, unknown JSON field, oversized frame, secret-bearing argument, or a mutating command lacking a valid same-domain capability token (including a dev token presented to a production cluster)
- WHEN `kiln2 mcp-serve` processes the request
- THEN it MUST fail closed with a structured JSON-RPC error containing zero echoed secrets
- AND MUST NOT dispatch any `SdlcCommand` or mutate Aspen dataspace state.

### Requirement: Live Aspen/Lattice fleet CLI transport and projection server boundary

r[kiln2.triad_native.live_fleet_cli_transport] `crates/kiln-cli` MUST wire live Aspen Multi-Raft transport (`wire-live-aspen-raft-transport`), Lattice DAG submission, and live Cockpit projection streaming (`live-cockpit-projection-stream`) for `--aspen-endpoint` / `--lattice-endpoint` invocations and `kiln2 fleet-serve` strictly over `bounded-http-core` and standard portable I/O, verifying `COCKPIT_DTO_SCHEMA_BLAKE3` parity and monotonic Aspen generations on every response with zero `reqwest`, zero `rusqlite`/SQLite, zero `openssl-sys`, zero Nix, zero `.py`/`.sh` scripts, and workspace ceilings preserved (`<= 8` crates, `<= 12_000` shipped prod LOC, 0 CVEs / 0 `deny.toml` ignores).

#### Scenario: Live fleet CLI query and projection server stream verified Aspen state

r[kiln2.triad_native.live_fleet_cli_transport.accepted]
- GIVEN live Aspen and Lattice endpoints returning a valid `SdlcDataspaceSnapshot` and `CockpitSnapshotEnvelope` pinned to `COCKPIT_DTO_SCHEMA_BLAKE3`
- WHEN an operator runs `kiln2 --aspen-endpoint <url> status`, `cockpit-contract`, `triad-status`, or serves projections via `kiln2 fleet-serve`
- THEN `kiln-cli` MUST frame requests through `bounded-http-core`, verify schema-digest and generation invariants, emit the verified JSON payload, and exit with `ExitCode::SUCCESS`.

#### Scenario: Unreachable authority, stale generation, or schema-digest mismatch fails closed without empty-state fallback

r[kiln2.triad_native.live_fleet_cli_transport.rejected]
- GIVEN a live `--aspen-endpoint` or `kiln2 fleet-serve` request encountering an unreachable endpoint, a regressed/stale Aspen generation, a mismatched `COCKPIT_DTO_SCHEMA_BLAKE3`, or a non-HTTPS/disallowed destination URL
- WHEN `kiln-cli` evaluates the response or transport error
- THEN it MUST fail closed with a structured error and `ExitCode::FAILURE`
- AND MUST NEVER silently fall back to an empty in-memory `SdlcDataspaceActor` snapshot.
