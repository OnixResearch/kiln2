## ADDED Requirements

### Requirement: Typed Aspen Multi-Raft transport binding and Lattice Cairn DAG dispatch

r[kiln2.triad_native.live_aspen_lattice_dispatch] `kiln-aspen-actors` MUST emit deterministic Preserves-packed Multi-Raft transport frames tagged by `(group_id, profile, generation, group_binding_ref)` for all four SDLC partitions while remaining `#![no_std]` and free of ambient clocks or direct I/O, and `kiln-lattice-compiler` MUST bind compiled Cairn execution DAGs to content-addressed submission envelopes validated against `aspen.ncl`.

#### Scenario: Partition transport frame and compiled Cairn DAG envelope validate cleanly

r[kiln2.triad_native.live_aspen_lattice_dispatch.accepted]
- GIVEN a valid `SdlcPartitionRouter` envelope and a compiled Cairn verification DAG for an active change
- WHEN transport frame encoding and Lattice submission envelope validation execute
- THEN both MUST succeed deterministically with `#![no_std]` purity preserved and zero `cargo-octet guard --pure-core` findings.

#### Scenario: Mismatched partition binding or ambient I/O fails closed

r[kiln2.triad_native.live_aspen_lattice_dispatch.rejected]
- GIVEN a transport frame with a mismatched `group_binding_ref` or stale generation, or any ambient clock/I/O call inside `kiln-aspen-actors`
- WHEN validation or `cargo-octet guard --pure-core` runs
- THEN admission MUST fail closed without dispatching to Raft or Lattice.
