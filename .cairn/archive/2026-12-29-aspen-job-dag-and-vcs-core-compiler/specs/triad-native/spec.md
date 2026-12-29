## ADDED Requirements

### Requirement: Pure `#![no_std]` `molten-job-dag-core` scheduling and ambient-token refusal in `kiln-lattice-compiler`

r[kiln2.triad_native.aspen_job_dag_compiler_delegation] `kiln-lattice-compiler/src/dag.rs` MUST delegate deterministic workflow DAG scheduling, acyclicity/dependency readiness planning, and ambient-token refusal checks (`AmbientTokenOrder`, typed `JobDagError`) to Aspen's `#![no_std]` `molten-job-dag-core` (`default-features = false`). Every admitted `CairnDagSubmissionEnvelope` MUST carry mandatory non-empty `non_claims`, valid `aspen.ncl` `cairn-changes` partition bindings, and zero forbidden shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`). Delegation MUST preserve `--pure-core` isolation on `kiln-lattice-compiler` (4/7 pure-core crates), `#![no_std]` + `alloc` in `kiln-domain` and `kiln-aspen-actors`, `#![forbid(unsafe_code)]`, `<= 8` workspace crates, `<= 12_000` shipped prod LOC (targeting net subtractive compression), `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), and `0` Octet/Vein findings.

#### Scenario: Acyclic, ambient-token-free, non-shell-glue workflow compiles through `molten-job-dag-core`

r[kiln2.triad_native.aspen_job_dag_compiler_delegation.accepted]
- GIVEN a compiled Cairn, host-drain, or merge-train workflow DAG with acyclic dependencies, direct non-shell-glue executables (`kiln2`, `cargo`, `lattice`, `nu`, `mantle`), zero ambient tokens, valid `aspen.ncl` `cairn-changes` bindings, and non-empty `non_claims`
- WHEN `kiln-lattice-compiler/src/dag.rs` schedules the workflow and checks ambient tokens through `molten-job-dag-core`
- THEN it MUST emit a deterministic `SdlcExecutionDag` and content-addressed `CairnDagSubmissionEnvelope` with non-empty `non_claims`, pass `cargo-octet guard --pure-core` with `0` findings, and achieve net subtractive shipped prod LOC.

#### Scenario: Ambient token, cyclic dependency, forbidden shell glue, or missing `non_claims` fails closed with `JobDagError`

r[kiln2.triad_native.aspen_job_dag_compiler_delegation.rejected]
- GIVEN a workflow DAG containing a refused ambient token flagged by `AmbientTokenOrder`, a dependency cycle or unknown node, a forbidden shell-glue executable (`sh`, `bash`, `python3`), a mismatched `aspen.ncl` partition binding, or empty `non_claims`
- WHEN `kiln-lattice-compiler/src/dag.rs` evaluates the workflow via `molten-job-dag-core`
- THEN admission MUST fail closed mapping the typed `JobDagError` into `DagError` without emitting any `SdlcExecutionDag` or `CairnDagSubmissionEnvelope`.

### Requirement: Unified `#![no_std]` `molten-vcs-core` commit, OID, ref, COB, and CoW workspace validation across forges

r[kiln2.triad_native.aspen_vcs_core_forge_unification] `kiln-forge-github` and `kiln-forge-radicle` MUST delegate commit, tree, OID, and ref-name validation (`VcsCommit`, `VcsTree`, `VcsDigest`, `validate_git_oid`, `validate_ref_name`) and Radicle COB plus copy-on-write virtual workspace metadata (`CobRecord`, `VirtualWorkspaceLease`) to Aspen's `#![no_std]` `molten-vcs-core` (`default-features = false`), eliminating duplicate per-forge validation helpers (`0` Vein clone diagnostics) and achieving net subtractive shipped production LOC within `<= 12_000` prod LOC and `<= 8` workspace crates. Both forge crates MUST preserve `#![forbid(unsafe_code)]`, zero `git2`, zero `libpijul`, zero `reqwest`, zero `openssl-sys`, zero SQLite, zero `.py`/`.sh` glue, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), `0` Octet/Vein findings, and mandatory non-empty `non_claims` on emitted forge/qualification receipts.

#### Scenario: Valid GitHub and Radicle commits, refs, COBs, and CoW workspace metadata pass unified `molten-vcs-core` validation

r[kiln2.triad_native.aspen_vcs_core_forge_unification.accepted]
- GIVEN a valid GitHub webhook/egress payload with canonical 40-hex Git OID (`validate_git_oid`), valid ref name (`validate_ref_name`), and `VcsCommit`/`VcsTree`/`VcsDigest` metadata, alongside a valid Radicle patch/COB frame carrying a valid `CobRecord`, `VirtualWorkspaceLease`, and `AuthorizedPublicationReceipt`
- WHEN `kiln-forge-github` and `kiln-forge-radicle` validate ingress and egress records through `molten-vcs-core`
- THEN both forge crates MUST admit the records with deterministic `VcsDigest` bindings, zero duplicate OID/ref validator clones in `vein`, `0` CVEs, and `0` `deny.toml` ignores.

#### Scenario: Malformed Git OID, traversal ref name, invalid `VcsCommit`/`VcsTree`, or tampered COB/CoW metadata fails closed

r[kiln2.triad_native.aspen_vcs_core_forge_unification.rejected]
- GIVEN a GitHub or Radicle payload carrying an uppercase/truncated/non-hex Git OID, a traversal or control-byte ref name (`../`, `..`, NUL/newline), an invalid `VcsCommit` or `VcsTree` entry, an oversized or malformed Radicle `CobRecord`, or an invalid `VirtualWorkspaceLease`
- WHEN `kiln-forge-github` or `kiln-forge-radicle` validates the payload through `molten-vcs-core`
- THEN validation MUST fail closed with a typed `GithubForgeError` or `RadicleForgeError` without mutating replay ledgers or emitting outbound forge requests or `rad` egress plans.
