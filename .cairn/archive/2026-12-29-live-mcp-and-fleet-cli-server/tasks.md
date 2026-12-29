## Phase 1: Live MCP JSON-RPC 2.0 Server & Capability-Gated Tool Dispatch

- [x] [parallel] Implement bounded JSON-RPC 2.0 stdio MCP server (`kiln2 mcp-serve`) in `crates/kiln-cli/src/mcp.rs` deriving `tools/list` directly from `describe_mcp_surface()`, dispatching all 11 read-only tools plus capability-authenticated Aspen `SdlcCommand` mutation tools with `#[serde(deny_unknown_fields)]` and `secret-screen-core` hygiene linked to r[kiln2.triad_native.live_mcp_jsonrpc_server].
- [x] [serial] Wire `Command::McpServe` and canonical tool registry updates in `crates/kiln-cli/src/{main.rs,commands.rs}` with unit and negative-deny tests (unknown tool, unknown JSON field, oversized frame, missing/cross-domain capability token, secret-bearing argument) linked to r[kiln2.triad_native.live_mcp_jsonrpc_server].

## Phase 2: Live Fleet CLI Transport & Projection Server Wiring

- [x] [parallel] Implement `bounded-http-core`-framed live Aspen/Lattice transport adapter and `kiln2 fleet-serve` listener in `crates/kiln-cli/src/server.rs` consuming `wire-live-aspen-raft-transport` partition frames and `live-cockpit-projection-stream` envelopes with `COCKPIT_DTO_SCHEMA_BLAKE3` pinning and zero `reqwest`/SQLite/`std::os::unix` linked to r[kiln2.triad_native.live_fleet_cli_transport].
- [x] [serial] Wire `--aspen-endpoint`, `--lattice-endpoint`, and `Command::FleetServe` in `crates/kiln-cli/src/{main.rs,commands.rs,Cargo.toml}` so live mode never falls back to empty local `snap()` state and fails closed with `ExitCode::FAILURE` on unreachable authority, stale generation, or schema-digest mismatch linked to r[kiln2.triad_native.live_fleet_cli_transport].

## Phase 3: Workspace Ratchets, Pure-Core Guard & Cairn Landing

- [x] [serial] Run `cargo test -p kiln-cli -p kiln-conformance --locked`, `cargo check -p kiln-domain -p kiln-aspen-actors --no-default-features --locked`, `cargo deny check advisories`, and `nu scripts/vein_octet_precommit.nu all` confirming `<= 8` crates, `<= 12_000` prod LOC, 0 CVEs / 0 `deny.toml` ignores, `#![forbid(unsafe_code)]`, 4/7 pure-core crates clean, and zero `.py`/`.sh` files linked to r[kiln2.triad_native.live_mcp_jsonrpc_server] and r[kiln2.triad_native.live_fleet_cli_transport].
- [x] [serial] Verify strict Cairn validation and narrow claim footprint (`cairn check live-mcp-and-fleet-cli-server --root . --merge-safety --strict`, `cairn footprints kiln-claims live-mcp-and-fleet-cli-server --root . --repo OnixResearch/kiln2`) and land via `cairn land live-mcp-and-fleet-cli-server --today --execute` on `ouroboros/cairn-live-mcp-and-fleet-cli-server` linked to r[kiln2.triad_native.live_mcp_jsonrpc_server] and r[kiln2.triad_native.live_fleet_cli_transport].
