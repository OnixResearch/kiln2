## Why

`scripts/lattice_ouroboros.nu` currently enqueues every item returned by `cairn implementation-ready` directly into `lattice queue` without first compiling a conflict-free maximal wave frontier against `.cairn/claim-units.ncl`, verifying unit mapping completeness, or pairing dispatch with Aspen narrow claim fences and copy-on-write (CoW) worker workspaces across physical hosts (`britton-desktop`, `aspen3`, `spark-*`). Without a pure compiler stage in `crates/kiln-lattice-compiler` and deterministic worker binding in `scripts/lattice_ouroboros.nu`, concurrent autonomous workers can collide on overlapping claim units, silently attempt unmapped paths, or operate on mutable shared checkouts rather than fenced CoW workspaces.

Compiling maximal conflict-free Cairn waves in `crates/kiln-lattice-compiler` and pairing capability-tagged `lattice queue` dispatch (`autonomous-non-tcb` vs `tcb-human-ban5-required`) and `lattice implementation-attempt` / `herdr-kiln` execution with Aspen `molten-fastpath-core` narrow claim fences and `molten-vcs-core` / `aspen-vcs-gateway` CoW workspaces eliminates ad-hoc branch collisions while upholding every `kiln2` invariant: `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `--pure-core` on 4/7 crates (including `kiln-lattice-compiler`), `#![no_std]` + `alloc` on `kiln-domain` and `kiln-aspen-actors`, `#![forbid(unsafe_code)]`, `Blake3Hex64::parse_non_placeholder_wire`, `contracts/ouroboros-contracts.ncl`, `deny.toml` (`ignore = []` plus `[bans]` `ed25519-dalek:<3.0.0`, `curve25519-dalek:<5.0.0`), `0` CVEs, `0` Octet/Vein findings, Mantle-only builds (`nix_invocations_allowed = 0`), zero Python/POSIX shell glue, zero hardcoded host paths, and mandatory non-empty `non_claims`.

## What Changes

- Add a pure deterministic wave-frontier compiler module in `crates/kiln-lattice-compiler` that consumes `cairn implementation-ready` candidates and `.cairn/claim-units.ncl` unit rules, resolves maximal pairwise-disjoint Cairn waves (respecting hierarchical prefix overlap and shared-append boundaries), validates non-placeholder BLAKE3 digests via `Blake3Hex64::parse_non_placeholder_wire`, classifies each item strictly into capability-tagged `lattice queue` work items (`autonomous-non-tcb` vs `tcb-human-ban5-required`), and emits canonical BLAKE3 dispatch manifests carrying mandatory non-empty `non_claims`.
- Extend `scripts/lattice_ouroboros.nu` (pure Nushell, zero POSIX/Python shell glue, zero Nix, zero hardcoded host paths) to invoke the compiled wave-frontier plan, enqueue capability-tagged work items into `lattice queue`, and bind `lattice implementation-attempt` / `herdr-kiln` worker execution strictly to admitted wave items while enforcing `contracts/ouroboros-contracts.ncl` command/digest invariants.
- Add pure CoW-workspace fencing and placement-binding planning in `crates/kiln-lattice-compiler` and orchestration wiring in `scripts/lattice_ouroboros.nu` that pairs sub-millisecond Aspen `molten-fastpath-core` narrow claim fences with `molten-vcs-core` (`VirtualWorkspaceLease`) / `aspen-vcs-gateway` CoW worker workspaces across physical hosts (`britton-desktop`, `aspen3`, `spark-*`), failing closed before spawning any worker if footprints overlap, if any changed path is unmapped in `.cairn/claim-units.ncl`, if a narrow fast-path fence is denied or stale, or if a non-TCB worker attempts to lease a `tcb-human-ban5-required` work item.
- Preserve strict `--pure-core` isolation on `crates/kiln-lattice-compiler` (zero ambient clocks, zero filesystem/network I/O, zero shell-glue executables) and keep workspace crate count `<= 8`, shipped prod LOC `<= 12_000`, `0` CVEs / `0` `deny.toml` ignores, and `0` Octet/Vein findings.

## Impact

- **Files**: `crates/kiln-lattice-compiler/src/wave_dispatch.rs` (or module within `crates/kiln-lattice-compiler/src/`), `crates/kiln-lattice-compiler/src/lib.rs`, `scripts/lattice_ouroboros.nu` (plus pure-Nushell helper dispatch checks under `scripts/`).
- **Invariants & Testing**:
  - `cargo check -p kiln-domain -p kiln-aspen-actors --no-default-features --locked` (`#![no_std]` + `alloc` proof preserved)
  - `cargo test -p kiln-lattice-compiler -p kiln-conformance --locked`
  - `cargo clippy -p kiln-lattice-compiler --all-targets --locked -- -D warnings`
  - `cargo-octet guard --pure-core` (`0` findings across all 4/7 pure-core crates including `kiln-lattice-compiler`)
  - `cargo deny check advisories` and `cargo deny check bans` (`0` CVEs, `deny.toml` `ignore = []`, `ed25519-dalek >= 3.0.0`, `curve25519-dalek >= 5.0.0`)
  - `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` (`0` findings)
  - `rustfmt --edition 2024 --check crates/kiln-lattice-compiler/src/*.rs`
  - `nu scripts/vein_octet_precommit.nu all` and `cairn validate --root . --strict`
