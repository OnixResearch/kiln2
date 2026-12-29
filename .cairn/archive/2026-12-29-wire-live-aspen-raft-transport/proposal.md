## Why

`kiln-aspen-actors` already isolates all four SDLC Multi-Raft partitions (`claims`, `host-drains`, `merge-train`, `cairn-changes`) with Preserves canonical packed dataspace transitions and Section 4.1 reconfiguration barriers, while `kiln-lattice-compiler` compiles Cairn verification and host-drain DAGs. Wiring live Aspen/Molten transport endpoints and Lattice worker dispatch over these verified schemas completes end-to-end Cairn-driven cluster execution.

## What Changes

- Bind `kiln-aspen-actors::SdlcPartitionRouter` to live Aspen/Molten Multi-Raft group handles declared in `aspen.ncl` without introducing SQLite or custom Raft consensus.
- Wire `kiln-lattice-compiler` DAG execution envelopes to submit compiled Cairn verification and self-build workflows directly to the live `lattice` daemon.
- Preserve strict `kiln-domain` `#![no_std]` isolation and zero-CVE supply chain invariants.

## Impact

- **Files**: `crates/kiln-aspen-actors/src/partitions.rs`, `crates/kiln-aspen-actors/src/actor.rs`, `crates/kiln-lattice-compiler/src/dag.rs`
- **Testing**: `cargo check -p kiln-aspen-actors --no-default-features --locked`, `cargo test -p kiln-aspen-actors -p kiln-lattice-compiler -p kiln-conformance --locked`, `nu scripts/vein_octet_precommit.nu all`
