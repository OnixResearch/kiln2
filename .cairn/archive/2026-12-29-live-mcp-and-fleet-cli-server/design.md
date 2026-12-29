## Context

In `OnixResearch/kiln2`'s Functional Core / Imperative Shell (FCIS) architecture, four of the seven shipped crates (`kiln-domain`, `kiln-aspen-actors`, `kiln-lattice-compiler`, `kiln-projections`) are pure-core crates guarded by `cargo-octet guard --pure-core`, with `kiln-domain` and `kiln-aspen-actors` additionally `#![no_std]` under `--no-default-features`. `crates/kiln-cli` is the designated imperative I/O boundary. Once `wire-live-aspen-raft-transport` (Preserves-packed Multi-Raft frames and Lattice DAG submission envelopes) and `live-cockpit-projection-stream` (live `CockpitSnapshotEnvelope` streaming with pinned `COCKPIT_DTO_SCHEMA_BLAKE3`) land, `kiln-cli` can host both the live MCP JSON-RPC 2.0 server and live fleet CLI transport without adding a 9th crate (`MAX_WORKSPACE_CRATES = 8`) or exceeding the `12_000` production Rust LOC ceiling.

## Decisions

### Decision: Confine all MCP JSON-RPC 2.0 and fleet HTTP/stdio transport strictly to `crates/kiln-cli` over `bounded-http-core`

**Choice:** Implement `crates/kiln-cli/src/mcp.rs` (line-delimited JSON-RPC 2.0 stdio transport and schema-validated tool router) and `crates/kiln-cli/src/server.rs` (live Aspen/Lattice/Cockpit transport client and `fleet-serve` listener) using only `std::net` / `std::io` + `bounded-http-core` framing and existing workspace crates, with zero `reqwest`, zero `rusqlite`/SQLite, zero `openssl-sys`, zero `std::os::unix`, and `#![forbid(unsafe_code)]`.

**Rationale:** Preserves the 8-crate ceiling, zero-CVE / zero-ignore `deny.toml` supply chain, cross-platform portability (zero `std::os::unix`), and strict 4/7 pure-core separation so `cargo-octet guard --pure-core` remains clean on every pure crate.

### Decision: Separate read-only MCP projections from capability-authenticated Aspen mutations (`receipt_grants_authority = false`)

**Choice:** Keep all 11 tools currently enumerated in `describe_mcp_surface()` strictly `read_only = true`, and require any mutating MCP tool (claim acquire/renew/transfer/release, host-drain start/observe/verify, merge-verdict dispatch) to present a valid Aspen trust-domain capability token (`SdlcProductionAuthority` / `SdlcDevAuthority` non-interconvertible wire token) and exact `(group_id, profile, generation, group_binding_ref)` partition routing before submitting a Preserves-packed `SdlcCommand` frame. Enforce `#[serde(deny_unknown_fields)]`, bounded request payload sizes, and `secret-screen-core` screening on all tool arguments and error payloads.

**Rationale:** Upholds `aspen.ncl`'s `receipt_grants_authority = false` and trust-domain isolation invariants (`CrossDomainWireToken` rejection), prevents accidental mutation through read-only MCP sessions, and guarantees fail-closed error responses on unknown fields, stale generations, or secret-bearing inputs.

### Decision: Fail closed on schema-digest drift, stale generations, or unreachable live endpoints

**Choice:** When `--aspen-endpoint` or `--lattice-endpoint` is provided to `kiln2` subcommands or `kiln2 fleet-serve`, never silently fall back to the empty in-memory `snap()` actor; instead verify the remote `CockpitSnapshotEnvelope::schema_blake3 == COCKPIT_DTO_SCHEMA_BLAKE3`, monotonic Aspen generation, and `bounded-http-core` response bounds, returning structured JSON error envelopes and `ExitCode::FAILURE` on any verification or transport failure. Keep offline deterministic evaluation intact only when explicitly invoked without live endpoints (matching existing CLI unit tests).

**Rationale:** Prevents split-brain operator views or silent empty-cluster reporting during network partitions, keeps `kiln2` compliant with `kiln2.triad_native.schema_parity` and `kiln2.rising_tide.fail_closed_cli`, and preserves backward compatibility for pure offline gate checks (`ouroboros-check`, `rising-tide-check`, `cairn-build-gate`, `rsi-gate`, `cas-plan`).

## Risks / Trade-offs

- **Production LOC ceiling (`<= 12_000`):** `crates/kiln-cli/src/commands.rs` and `main.rs` already hold significant CLI surface; `mcp.rs` and `server.rs` must stay concise and reuse pure handlers in `commands.rs` rather than duplicating validation logic (avoiding Vein clone seams as well as LOC budget overruns).
- **MCP protocol drift:** Hard-coding JSON-RPC 2.0 tool descriptors separately from `describe_mcp_surface()` risks drift; `tools/list` in `mcp.rs` must derive directly from the single canonical descriptor table in `commands.rs`.
- **No-Cairn-No-Land & TCB freeze:** This change stays strictly inside `crates/kiln-cli` (zero TCB files touched), verifies under the previous-generation verifier law (`candidate_gen != trusted_verifier_gen`), and lands exclusively via `cairn land live-mcp-and-fleet-cli-server --today --execute`.
