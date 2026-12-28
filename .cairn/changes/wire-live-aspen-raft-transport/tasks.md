## Phase 1: Aspen Transport & Lattice Dispatch Wiring

- [ ] [serial] Bind `SdlcPartitionRouter` partition envelopes to typed Aspen/Molten Multi-Raft transport frames in `crates/kiln-aspen-actors/src/{partitions,actor}.rs` linked to r[kiln2.triad_native.live_aspen_lattice_dispatch].
- [ ] [serial] Wire `compile_cairn_execution_dag` submission envelopes in `crates/kiln-lattice-compiler/src/dag.rs` and verify `#![no_std]` purity, differential shadow parity, and `cairn land wire-live-aspen-raft-transport --today --execute` linked to r[kiln2.triad_native.live_aspen_lattice_dispatch].
