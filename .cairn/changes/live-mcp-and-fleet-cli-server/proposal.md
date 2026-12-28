## Why

`crates/kiln-cli` (`kiln2`) already exposes 12 subcommands (`status`, `claims`, `drain-plan`, `train-compile`, `cockpit-contract`, `rising-tide-check`, `ouroboros-check`, `cas-plan`, `rsi-gate`, `cairn-build-gate`, `triad-status`, `mcp-describe`), but `commands::snap` currently instantiates a fresh empty in-memory `SdlcDataspaceActor` per invocation and `mcp-describe` only prints a static 11-tool `McpSurfaceDescriptor` JSON without serving live MCP JSON-RPC 2.0 requests or connecting to a live Aspen/Molten cluster and Cockpit projection stream. Building on `wire-live-aspen-raft-transport` and `live-cockpit-projection-stream`, wiring the live MCP JSON-RPC 2.0 server and live fleet CLI client/server edge inside `kiln-cli` turns `kiln2` into an operational operator and agent control-plane surface while keeping all I/O strictly confined to `kiln-cli`.

## What Changes

- Add a live JSON-RPC 2.0 MCP server subcommand (`kiln2 mcp-serve`) in `crates/kiln-cli/src/` serving exact tool parity with `describe_mcp_surface()` for all 11 read-only projection and gate tools plus capability-authenticated Aspen partition mutation tools (`SdlcCommand` over `(group_id, profile, generation, group_binding_ref)`), enforcing `#[serde(deny_unknown_fields)]`, bounded request framing, and `secret-screen-core` hygiene.
- Wire live Aspen Multi-Raft and Lattice transport endpoints (`--aspen-endpoint`, `--lattice-endpoint`) and a live fleet projection/dispatch server mode (`kiln2 fleet-serve`) in `crates/kiln-cli/src/` replacing the empty local `snap()` default whenever live endpoints are configured, consuming `wire-live-aspen-raft-transport` frames and `live-cockpit-projection-stream` envelopes over `bounded-http-core` with deterministic fail-closed non-zero exits.
- Preserve all `kiln2` hard invariants: `<= 8` workspace crates, `<= 12_000` shipped prod LOC, 0 CVEs and 0 `deny.toml` ignores, `#![forbid(unsafe_code)]`, zero `std::os::unix`, zero `.split_at(`, zero `reqwest`/`rusqlite`/`git2`/`libpijul`/SQLite/Nix, 4/7 pure-core crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) strictly I/O-free, and No-Cairn-No-Land / TCB-freeze compliance.

## Impact

- **Files**: `crates/kiln-cli/Cargo.toml`, `crates/kiln-cli/src/{main.rs,commands.rs,mcp.rs,server.rs}`
- **Testing**: `cargo test -p kiln-cli -p kiln-conformance --locked`, `cargo check -p kiln-domain -p kiln-aspen-actors --no-default-features --locked`, `nu scripts/vein_octet_precommit.nu all`, `cairn check live-mcp-and-fleet-cli-server --root . --merge-safety --strict`
