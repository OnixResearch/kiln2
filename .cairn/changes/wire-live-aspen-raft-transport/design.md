## Context

Once `align-cross-language-schemas` lands, Rust, TypeScript, and Lean 4 share exact schema parity across claims, drains, and projection envelopes. Connecting live Aspen Multi-Raft transport and Lattice execution dispatch builds directly on those verified schemas.

## Decisions

### Decision: Keep `kiln-aspen-actors` `#![no_std]` pure while exposing typed transport adapter traits

**Choice:** Express Aspen Multi-Raft RPC submission and Lattice workflow dispatch through deterministic, logical-time-only envelopes in `kiln-aspen-actors` and `kiln-lattice-compiler`, keeping all I/O strictly at the `kiln-cli` boundary.

**Rationale:** Preserves FCIS pure-core compliance (`cargo-octet guard --pure-core`) and deterministic shadow replay testing via `differential-execution-core`.

## Risks / Trade-offs

- Must never leak ambient clocks, blocking sockets, or WASI host calls into `kiln-aspen-actors` or `kiln-domain`.
