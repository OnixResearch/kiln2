## Context

Three crates in `OnixResearch/kiln2` currently carry overlapping pure scheduling and VCS validation logic that Aspen already centralizes in `#![no_std]` + `#![forbid(unsafe_code)]` crates:

1. **Workflow DAG Scheduling & Ambient-Token Refusal (`crates/kiln-lattice-compiler/src/dag.rs` -> `molten-job-dag-core`)**: `kiln-lattice-compiler` is one of `kiln2`'s 4/7 `--pure-core` crates. Its `dag.rs` compiles Cairn verification, host-drain, and merge-train workflows into deterministic `SdlcExecutionDag` plans and content-addressed `CairnDagSubmissionEnvelope` records bound to `aspen.ncl`. Delegating topological DAG planning, dependency-readiness scheduling, port/output routing, and ambient-token refusal (`graph::AmbientTokenOrder`, `denial::JobDagError`) to `molten-job-dag-core` aligns `kiln2` workflow plans directly with Aspen's canonical job DAG kernel while rejecting ambient tokens and forbidden shell-glue executables fail closed.
2. **Unified Forge VCS Validation (`crates/kiln-forge-github` + `crates/kiln-forge-radicle` -> `molten-vcs-core`)**: Both forge crates independently validate Git commit OIDs, branch/tag ref names, repository identifiers, and commit/tree/COB metadata. Delegating these checks to Aspen's `#![no_std]` `molten-vcs-core` (`VcsCommit`, `VcsTree`, `VcsDigest`, `validate_git_oid`, `validate_ref_name`, `validate_repo_name`, `CobRecord`, `VirtualWorkspaceLease`) removes duplicate validation logic, prevents Vein clone-seam regressions, and guarantees identical VCS grammar across GitHub and Radicle ingress/egress paths without introducing `git2` or `libpijul`.

## Decisions

### Decision: Back `kiln-lattice-compiler/src/dag.rs` with `molten-job-dag-core` while preserving `--pure-core`

**Choice:** Add `molten-job-dag-core` (`default-features = false`) to `crates/kiln-lattice-compiler/Cargo.toml` and map `CompiledWorkflow` stages into `molten-job-dag-core` graph/plan records with a pure `AmbientTokenOrder` scanner and typed `JobDagError` mapping into `DagError`. Reject any workflow carrying ambient tokens (unpinned ambient credentials, host paths, or clock/env tokens) or forbidden shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`), and attach mandatory non-empty `non_claims` to every emitted `CairnDagSubmissionEnvelope`.

**Rationale:** `molten-job-dag-core` links zero clocks, entropy, filesystem, network, or Nickel runtime code, so `kiln-lattice-compiler` remains strictly `--pure-core` under `cargo-octet guard --pure-core`, removes hand-rolled scheduling glue in `dag.rs`, and enforces deterministic Aspen-compatible job DAG digests.

### Decision: Unify GitHub and Radicle VCS, COB, and CoW workspace validation on `molten-vcs-core`

**Choice:** Add `molten-vcs-core` (`default-features = false`) to `crates/kiln-forge-github/Cargo.toml` and `crates/kiln-forge-radicle/Cargo.toml`. Replace ad-hoc `GitRevision` hex checks and ref/repo validators in `kiln-forge-github/src/{ingress,egress}.rs` with `molten_vcs_core::{validate_git_oid, validate_ref_name, validate_repo_name, VcsCommit, VcsTree, VcsDigest}` and route Radicle commit/ref/COB/workspace metadata validation in `kiln-forge-radicle/src/{ingress,publication}.rs` through `molten_vcs_core::{validate_git_oid, validate_ref_name, VcsCommit, VcsTree, VcsDigest, CobRecord, VirtualWorkspaceLease}`, keeping `AuthorizedPublicationReceipt` gating and `secret-screen-core` hygiene intact.

**Rationale:** Eliminates duplicate OID/ref/metadata validation across both forge crates (`0` Vein clone diagnostics), keeps zero `git2` / `libpijul` / `openssl-sys` / `reqwest` dependencies, and guarantees byte-consistent BLAKE3 VCS digests between `kiln2` forges and Aspen's VCS state machine.

### Decision: Enforce net subtractive shipped LOC compression and zero supply-chain drift

**Choice:** Delete replaced hand-rolled DAG scheduling and per-forge OID/ref validation helpers as each delegation lands, auditing total shipped production LOC across `kiln-lattice-compiler`, `kiln-forge-github`, and `kiln-forge-radicle` to ensure a net negative LOC delta well beneath the `<= 12_000` workspace ceiling and `<= 8` crates limit, with `cargo deny check advisories` enforcing `0` CVEs and `deny.toml` `ignore = []`.

**Rationale:** Keeps Wave 6 strictly subtractive while strengthening fail-closed invariants across both compiler and forge boundaries.

## Risks / Trade-offs

- **Error-variant mapping drift in `DagError`, `GithubForgeError`, or `RadicleForgeError`**: Existing CLI and conformance callers match specific typed errors. Mitigation: map `molten_job_dag_core::denial::JobDagError` and `molten_vcs_core::VcsModelError` / `VcsStateError` cleanly into typed variants without losing fail-closed diagnostic fidelity, and verify all `kiln-conformance` integration suites pass unchanged.
- **Pure-core boundary regression in `kiln-lattice-compiler`**: Any accidental `std` I/O, clock, or env feature pulled through a dependency would trip `cargo-octet guard --pure-core`. Mitigation: pin `molten-job-dag-core` with `default-features = false`, verify `cargo-octet guard --pure-core` returns `0` findings across all 4/7 pure-core crates, and run `nu scripts/vein_octet_precommit.nu all`.
- **Over-strict ref-name or OID normalization breaking legitimate Radicle RIDs or GitHub SHAs**: Radicle `rad:z...` repository identifiers differ from GitHub `owner/repo` slugs and 40-hex Git OIDs. Mitigation: apply `validate_git_oid` strictly to Git commit/patch OIDs, `validate_ref_name` to Git refs, and `CobRecord` / `VirtualWorkspaceLease` to Radicle COB & CoW workspace metadata while retaining explicit Radicle RID format validation.
