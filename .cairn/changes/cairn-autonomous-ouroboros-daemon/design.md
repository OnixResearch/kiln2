## Context

`OnixResearch/kiln2` is governed by the No-Cairn-No-Land principle and the five Ouroboros constitutional brakes encoded in `crates/kiln-domain/src/ouroboros.rs` (`kiln2.ouroboros-constitution.v1`, `kiln2.cairn-only-self-build.v1`). Because `kiln-domain` and `kiln-aspen-actors` are pure `#![no_std]` kernels and `kiln-lattice-compiler` and `kiln-projections` are pure-core crates (4/7 shipped pure-core crates), all autonomous daemon I/O, process invocation, claim fencing, and archival orchestration belong strictly in `crates/kiln-cli`, `scripts/cairn_self_build.nu`, and `workflows/*.ncl`. This change builds directly on `fast-precommit-antitheater-and-cas` (fast anti-theater + Bao CAS hygiene), `live-mcp-and-fleet-cli-server` (live Aspen/Lattice client/server boundary in `kiln-cli`), and `valence-ed25519-and-bao-attestation` (signed generation and 16 KiB Bao CAS verification).

## Decisions

### Decision: Make `cairn` selection, narrow Kiln claim fencing, and `cairn land` archival the sole autonomous mutation path

**Choice:** Implement `crates/kiln-cli/src/ouroboros_daemon.rs` (`kiln2 ouroboros-daemon`) and extend `scripts/cairn_self_build.nu` so every autonomous cycle executes a strict state machine: (1) query `cairn change next` and `cairn implementation-ready`, (2) synthesize narrow claim units via `cairn footprints kiln-claims <slug> --root . --repo OnixResearch/kiln2` and acquire an exclusive claim over live Aspen (failing closed on `unmapped_paths` or `has_conflicts`), (3) isolate execution onto `ouroboros/cairn-<slug>`, (4) run the previous trusted generation's verifier (`candidate_gen != trusted_verifier_gen`) plus Valence Ed25519 / 16 KiB Bao CAS verification and `evaluate_cairn_only_self_build`, and (5) land exclusively through `cairn land <slug> --today --execute` followed by deterministic claim release.

**Rationale:** Makes un-specified or out-of-footprint self-modification impossible at the daemon boundary, prevents overlapping autonomous edits through Aspen Multi-Raft claims, and guarantees every landed change leaves an archived Cairn audit trail and updated canonical specs.

### Decision: Enforce all five Ouroboros Constitutional Brakes non-bypassably in both daemon Rust and Lattice Nickel DAGs

**Choice:** Every autonomous cycle in `ouroboros_daemon.rs` and every conditional route in `workflows/{cairn-self-build,ouroboros-bootstrap,ouroboros-self-heal,ouroboros-rollout}.ncl` MUST delegate admission to `kiln_domain::evaluate_ouroboros_proposal` and `kiln_domain::evaluate_cairn_only_self_build`:
1. Channel isolation strictly under `ouroboros/cairn-<slug>` (never `main`).
2. Previous-generation verifier law (`candidate_gen != trusted_verifier_gen`, backed by distinct Valence Ed25519 + 16 KiB Bao CAS roots).
3. Circuit breaker halting after `MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT = 2` (`CircuitOpenEscalation`).
4. Both `differential_parity_passed = true` and `rising_tide_promoted = true` (`min_distinct_physical_hosts >= 2`, zero `cassette_replay` substitution, zero shell glue).
5. Constitutional TCB freeze across `CONSTITUTIONAL_TCB_PREFIXES`, `CONSTITUTIONAL_TCB_FILES`, and path-traversal/backslash inputs, escalating to `HumanApprovalRequired` unless `TcbApprovalAttestation::HumanWithBan5NegativeDeny` is verified.
Every daemon cycle receipt MUST carry non-empty explicit `non_claims`.

**Rationale:** Ensures the autonomous daemon cannot weaken its own constitution, self-certify its own candidate binary, loop infinitely on a broken incident fingerprint, or silently mutate frozen TCB files (`deny.toml`, `workflows/pre-commit.ncl`, `crates/kiln-conformance/**`, `crates/kiln-domain/src/ouroboros.rs`, etc.).

### Decision: Keep all orchestration strictly pure Nushell and typed Nickel workflows (zero `.py`/`.sh`, zero Nix)

**Choice:** Express all daemon helper scripts in `scripts/cairn_self_build.nu` and all Lattice DAGs in `workflows/*.ncl` using `pre-commit-prelude.ncl`, validating every workflow via `lattice lint <workflow> --strict`, `lattice plan`, `lattice sim --all-branches`, and `kiln-conformance::verify_ouroboros_workflows` / `find_forbidden_shell_glue_in_workflow`. Never invoke `sh`, `bash`, `zsh`, `dash`, `python`, `python3`, or `nix`.

**Rationale:** Preserves `kiln2`'s Mantle-native zero-Nix and Rising-Tide zero-shell-glue invariants, passes `kiln-conformance` Day-0 ceilings (`<= 8` crates, `<= 12_000` prod LOC, 0 CVEs / 0 `deny.toml` ignores, `#![forbid(unsafe_code)]`), and guarantees deterministic branch simulation in Lattice.

## Risks / Trade-offs

- **TCB boundary sensitivity in `workflows/`:** `workflows/pre-commit.ncl` and `workflows/pre-commit-prelude.ncl` are frozen Constitutional TCB files (`CONSTITUTIONAL_TCB_FILES`). This change MUST NOT edit either frozen pre-commit file; edits stay strictly within `workflows/cairn-self-build.ncl` and `workflows/ouroboros-{bootstrap,self-heal,rollout}.ncl`.
- **Claim lease expiry during long verification runs:** Long-running conformance + Rising-Tide multi-host checks could outlast a short claim lease; the daemon must renew its narrow claim monotonically with `expected_fence` and release it unconditionally in a deterministic drop/finally path on abort, escalation, or completion.
- **No silent auto-retry on unknown external effects:** Respecting `aspen.ncl` (`automatic_external_retry = false`), if `cairn land` or a remote host-drain stage returns an uncertain outcome, the daemon MUST halt fail-closed and escalate rather than retrying blindly.
