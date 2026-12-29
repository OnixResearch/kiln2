## ADDED Requirements

### Requirement: Autonomous No-Cairn-No-Land daemon loop with narrow claim fencing and `cairn land` archival

r[kiln2.domain_authority.cairn_autonomous_daemon_loop] `kiln2 ouroboros-daemon` (`crates/kiln-cli`), `scripts/cairn_self_build.nu`, and `workflows/cairn-self-build.ncl` MUST execute autonomous self-builds strictly through the No-Cairn-No-Land pipeline: selecting only implementation-ready changes via `cairn change next`, synthesizing and acquiring narrow non-overlapping Kiln claims via `cairn footprints kiln-claims` (`unmapped_paths == []`, `has_conflicts == false`, `<= 6` claims per holder), isolating edits strictly to channel `ouroboros/cairn-<slug>` and the change's declared `footprint.json`, verifying Valence Ed25519 + 16 KiB Bao CAS attestations and `evaluate_cairn_only_self_build`, landing exclusively via `cairn land <slug> --today --execute`, and deterministically releasing claims on completion or failure with zero `.py`/`.sh` scripts, zero shell glue, and zero Nix.

#### Scenario: Ready non-TCB Cairn change passes verification and archives cleanly through `cairn land`

r[kiln2.domain_authority.cairn_autonomous_daemon_loop.accepted]
- GIVEN an implementation-ready Cairn change `<slug>` with clean narrow `cairn footprints kiln-claims`, isolated on `ouroboros/cairn-<slug>`, touching only files inside its declared footprint, verified by a distinct trusted previous-generation binary with valid Valence Ed25519 and 16 KiB Bao CAS attestations
- WHEN `kiln2 ouroboros-daemon` and `workflows/cairn-self-build.ncl` execute one autonomous cycle
- THEN the daemon MUST acquire and fence the narrow claim, admit `evaluate_cairn_only_self_build`, archive the change via `cairn land <slug> --today --execute`, release the claim deterministically, and emit a cycle receipt with non-empty `non_claims`.

#### Scenario: Missing Cairn, conflicting claim, out-of-footprint edit, or unverified attestation halts fail closed

r[kiln2.domain_authority.cairn_autonomous_daemon_loop.rejected]
- GIVEN a proposed autonomous edit with no ready Cairn change, a `cairn footprints kiln-claims` conflict or unmapped path, any modified file outside `declared_footprint`, a channel not equal to `ouroboros/cairn-<slug>`, a failed `--merge-safety --git-diff --strict` check, or an invalid Valence Ed25519 / Bao CAS attestation
- WHEN `kiln2 ouroboros-daemon` or `scripts/cairn_self_build.nu` evaluates the cycle
- THEN the daemon MUST fail closed without running `cairn land` or mutating `main`, release any held claim deterministically, and exit non-zero.

### Requirement: Non-bypassable five Ouroboros Constitutional Brakes across daemon and Lattice workflows

r[kiln2.domain_authority.ouroboros_daemon_constitutional_brakes] `kiln2 ouroboros-daemon` and `workflows/ouroboros-{bootstrap,self-heal,rollout}.ncl` MUST enforce all five Constitutional Brakes from `crates/kiln-domain/src/ouroboros.rs` without bypass: (1) strict `ouroboros/cairn-<slug>` channel isolation forbidding `main`, (2) previous-generation verifier law requiring `candidate_gen != trusted_verifier_gen`, (3) circuit breaker halting at `MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT = 2` (`CircuitOpenEscalation`), (4) both `differential_parity_passed = true` and `rising_tide_promoted = true` (`min_distinct_physical_hosts >= 2`, zero `cassette_replay` substitution, zero shell glue), and (5) Constitutional TCB freeze over `CONSTITUTIONAL_TCB_PREFIXES`, `CONSTITUTIONAL_TCB_FILES` (including `workflows/pre-commit.ncl` and `workflows/pre-commit-prelude.ncl`), and path-traversal inputs requiring `TcbApprovalAttestation::HumanWithBan5NegativeDeny`, while preserving all Day-0 workspace ceilings (`<= 8` crates, `<= 12_000` prod LOC, 0 CVEs / 0 `deny.toml` ignores, `#![forbid(unsafe_code)]`, 4/7 pure-core crates).

#### Scenario: Distinct-generation multi-host promoted non-TCB cycle passes all five brakes

r[kiln2.domain_authority.ouroboros_daemon_constitutional_brakes.accepted]
- GIVEN an autonomous daemon candidate on `ouroboros/cairn-<slug>` with `candidate_gen != trusted_verifier_gen`, `prior_attempts < 2`, `differential_parity_passed = true`, `rising_tide_promoted = true` across at least 2 distinct physical hosts with zero shell glue, and zero TCB paths touched
- WHEN `kiln2 ouroboros-daemon` evaluates the candidate and `lattice lint --strict` + `lattice sim --all-branches` validate `workflows/ouroboros-{bootstrap,self-heal,rollout}.ncl`
- THEN `OuroborosDecision::AutonomousMergeAdmitted` MUST be reached with non-empty `non_claims` and all Lattice workflows MUST pass strict lint and branch simulation with zero shell-glue findings.

#### Scenario: Self-attestation, exhausted circuit breaker, cassette substitution, or unapproved TCB edit halts autonomous merge

r[kiln2.domain_authority.ouroboros_daemon_constitutional_brakes.rejected]
- GIVEN a daemon cycle targeting `main`, self-attesting with `candidate_gen == trusted_verifier_gen`, reaching `prior_attempts >= 2`, substituting `cassette_replay` for `fresh_physical_host`, invoking shell glue (`sh`/`bash`/`python3`), or modifying any frozen TCB path (such as `deny.toml`, `workflows/pre-commit.ncl`, `crates/kiln-conformance/**`, or `../` traversal) without `HumanWithBan5NegativeDeny`
- WHEN `kiln2 ouroboros-daemon` or `kiln-conformance::verify_ouroboros_workflows` executes
- THEN autonomous merge MUST halt fail closed (`Rejected`, `CircuitOpenEscalation`, or `HumanApprovalRequired`), `cairn land` MUST NOT execute, and the daemon MUST exit non-zero.
