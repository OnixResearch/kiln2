## Why

`crates/kiln-lattice-compiler/src/dag.rs` (836 lines) currently maintains bespoke workflow DAG scheduling, port/output routing checks, and submission-envelope validation alongside `execution-graph-core`, while `crates/kiln-forge-github/src/{ingress,egress}.rs` and `crates/kiln-forge-radicle/src/{ingress,publication}.rs` each duplicate Git OID, ref-name, commit/tree metadata, and Radicle COB validation logic. Aspen already ships two audited `#![no_std]` + `#![forbid(unsafe_code)]` pure kernels—`molten-job-dag-core` and `molten-vcs-core`—that own canonical job DAG scheduling with `AmbientTokenOrder` refusal and typed `JobDagError`, and unified VCS commit/tree/OID/ref/COB/workspace validation (`VcsCommit`, `VcsTree`, `VcsDigest`, `validate_git_oid`, `validate_ref_name`, `CobRecord`, `VirtualWorkspaceLease`).

Delegating `kiln-lattice-compiler/src/dag.rs` to `molten-job-dag-core` and unifying forge object/ref/COB validation across `kiln-forge-github` and `kiln-forge-radicle` on `molten-vcs-core` yields net subtractive shipped production LOC compression (`<= 12_000` ceiling, `<= 8` workspace crates), eliminates cross-forge validation duplication (`0` Octet/Vein findings), preserves `--pure-core` on `kiln-lattice-compiler` (4/7 pure-core crates) and `#![no_std]` + `alloc` in `kiln-domain` and `kiln-aspen-actors`, and maintains `#![forbid(unsafe_code)]`, `0` CVEs / `0` `deny.toml` ignores (`ignore = []`), Mantle-only zero-shell-glue execution, and mandatory non-empty `non_claims`.

## What Changes

- Delegate deterministic workflow DAG scheduling, acyclicity/routing admission, and ambient-token refusal checks (`graph::AmbientTokenOrder`, typed `denial::JobDagError`) in `crates/kiln-lattice-compiler/src/dag.rs` to Aspen's `#![no_std]` `molten-job-dag-core` (`default-features = false`), preserving `CairnDagSubmissionEnvelope`, `aspen.ncl` `cairn-changes` partition bindings, mandatory non-empty `non_claims`, `--pure-core` isolation on `kiln-lattice-compiler`, and zero shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`).
- Delegate commit, tree, OID, and ref-name validation (`VcsCommit`, `VcsTree`, `VcsDigest`, `validate_git_oid`, `validate_ref_name`, `validate_repo_name`, `validate_relative_path`) plus Radicle COB and copy-on-write virtual workspace metadata (`CobRecord`, `VirtualWorkspaceLease`) across `crates/kiln-forge-github/src/{ingress,egress,error}.rs` and `crates/kiln-forge-radicle/src/{ingress,publication,error}.rs` to Aspen's `#![no_std]` `molten-vcs-core` (`default-features = false`).
- Remove duplicated Git revision/OID/ref parsers and ad-hoc COB payload boundary checks between `kiln-forge-github` and `kiln-forge-radicle`, maintaining zero `git2`, zero `libpijul`, zero `reqwest`, zero `openssl-sys`, zero SQLite, zero `.py`/`.sh` glue, and zero Vein clone diagnostics (`vein/algo-equiv`, `vein/type-shape-clone`).
- Achieve net negative shipped production LOC across the three touched crates while upholding `<= 8` workspace crates, `<= 12_000` shipped prod LOC, `0` CVEs, `0` `deny.toml` ignores (`ignore = []`), `#![forbid(unsafe_code)]`, and `0` Octet/Vein findings.

## Impact

- **Files**: `crates/kiln-lattice-compiler/Cargo.toml`, `crates/kiln-lattice-compiler/src/dag.rs`, `crates/kiln-lattice-compiler/src/lib.rs`, `crates/kiln-forge-github/Cargo.toml`, `crates/kiln-forge-github/src/{ingress,egress,error,lib}.rs`, `crates/kiln-forge-radicle/Cargo.toml`, `crates/kiln-forge-radicle/src/{ingress,publication,error,lib}.rs` (plus workspace dependency entries in `Cargo.toml` / `Cargo.lock` during landing).
- **Invariants & Testing**:
  - `cargo test -p kiln-lattice-compiler -p kiln-forge-github -p kiln-forge-radicle -p kiln-conformance --locked`
  - `cargo clippy -p kiln-lattice-compiler -p kiln-forge-github -p kiln-forge-radicle --all-targets --locked -- -D warnings`
  - `cargo-octet guard --pure-core` (`0` findings across all 4/7 pure-core crates including `kiln-lattice-compiler`)
  - `cargo deny check advisories` (`0` CVEs, `deny.toml` `ignore = []`)
  - `vein . --include-same-repo --check-schema-drift --fail-on-schema-drift` (`0` findings, `0` cross-forge clone seams)
  - `rustfmt --edition 2024 --check crates/kiln-lattice-compiler/src/*.rs crates/kiln-forge-github/src/*.rs crates/kiln-forge-radicle/src/*.rs`
  - `nu scripts/vein_octet_precommit.nu all`
