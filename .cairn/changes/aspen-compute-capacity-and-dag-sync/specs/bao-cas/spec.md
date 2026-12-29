## ADDED Requirements

### Requirement: Aspen Liquid Compute capacity-aware placement and cgroup v2 reservation model

r[kiln2.bao_cas.aspen_liquid_compute_placement] `deploy/` Mantle-native Nickel manifests (`deploy/aspen-compute-capacity.ncl`, `deploy/kiln2-shadow.ncl`), `workflows/` Lattice DAGs (`workflows/host-drain-evacuate.ncl`, `workflows/cairn-self-build.ncl`), and `scripts/` pure-Nushell orchestration (`scripts/aspen_compute_placement.nu`, `scripts/cairn_self_build.nu`) MUST integrate Aspen's Liquid Compute capacity offers and cgroup v2 reservation model (`molten-compute-capacity` / `aspen-compute-agent.service`) so host drain placement and autonomous self-build dispatch target live verified host compute capacity (valid CPU/memory/storage headroom, active cgroup v2 delegation, bounded lease TTL, and non-cordoned host eligibility) instead of static host lists. Every manifest, workflow, and script MUST enforce `nix_invocations_allowed = 0`, canonical `/mantle/store` store prefix, zero POSIX/Python shell glue (`sh`, `bash`, `python`, `python3`), zero hardcoded host paths, mandatory non-empty `non_claims`, and zero weakening of `kiln2` workspace ceilings (`<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `deny.toml` `ignore = []`).

#### Scenario: Live verified Liquid Compute offer admits bounded cgroup v2 placement for drain and self-build workflows

r[kiln2.bao_cas.aspen_liquid_compute_placement.accepted]
- GIVEN valid Mantle-native manifests (`deploy/aspen-compute-capacity.ncl`, `deploy/kiln2-shadow.ncl` with `nix_invocations_allowed = 0` and non-empty `non_claims`) and live `aspen-compute-agent.service` capacity offers reporting sufficient CPU/memory/storage headroom, active cgroup v2 delegation, and a fresh bounded reservation TTL on an eligible non-cordoned host
- WHEN `scripts/aspen_compute_placement.nu` selects a placement target and `workflows/host-drain-evacuate.ncl` and `workflows/cairn-self-build.ncl` are validated with `mantle eval --no-cache`, `lattice lint --strict`, and `lattice sim --all-branches`
- THEN placement MUST bind the verified host capacity offer and cgroup v2 reservation lease with explicit `non_claims`, zero static-host override, zero Nix invocations, and zero shell-glue findings.

#### Scenario: Stale or insufficient capacity offer, missing cgroup v2 delegation, static host fallback, or Nix/POSIX glue fails closed

r[kiln2.bao_cas.aspen_liquid_compute_placement.rejected]
- GIVEN an expired or under-provisioned `aspen-compute-agent.service` capacity offer, unavailable cgroup v2 delegation, out-of-range reservation TTL, an attempt to fall back to an unverified static host list, missing `non_claims`, a hardcoded host path, or any `nix` / `sh` / `bash` / `python3` invocation
- WHEN `mantle eval --no-cache`, `scripts/aspen_compute_placement.nu`, or `lattice lint --strict` executes
- THEN placement and validation MUST fail closed with non-zero exit without dispatching a host drain evacuation or autonomous self-build.

### Requirement: Aspen native Iroh QUIC DAG sync and CoW VCS replication with 16 KiB Bao verification into `/mantle/store/`

r[kiln2.bao_cas.aspen_dag_sync_and_vcs_replication] `scripts/` (`scripts/aspen_dag_sync.nu`, `scripts/mantle_cas_bao.nu`, `scripts/mantle_adopt_kiln2.nu`) and `workflows/mantle-cas-bao.ncl` MUST replace ad-hoc `scp` binary and workspace transfer with Aspen's native content-addressed DAG and copy-on-write VCS replication (`molten-dag-sync`, `molten-artifacts`, `aspen-vcs-gateway.service`) over Iroh QUIC with fixed 16 KiB Bao (`BAO_CHUNK_BYTES = 16_384`) root verification, mandatory Ed25519 signature verification, bounded Aspen GC lease pinning (`1..=2_592_000` seconds), and fail-closed digest pinning targeting strictly `/mantle/store/`. Replication workflows and scripts MUST contain zero `scp` invocations, zero POSIX/Python shell glue, zero Nix (`nix_invocations_allowed = 0`), zero hardcoded host paths, mandatory non-empty `non_claims`, and zero weakening of `deny.toml` (`ignore = []`, `0` CVEs) or workspace crate/LOC ceilings.

#### Scenario: Signed Iroh QUIC DAG and CoW VCS replication verifies 16 KiB Bao root and pins digest into `/mantle/store/`

r[kiln2.bao_cas.aspen_dag_sync_and_vcs_replication.accepted]
- GIVEN a binary or CoW workspace artifact published via `molten-dag-sync` / `molten-artifacts` / `aspen-vcs-gateway.service` with a valid 64-hex 16 KiB Bao root (`chunk_bytes = 16_384`), valid Ed25519 signature against a pinned trust root, bounded Aspen GC lease TTL (`1..=2_592_000` seconds), canonical `/mantle/store/` target prefix, and non-empty `non_claims`
- WHEN `scripts/aspen_dag_sync.nu` and `workflows/mantle-cas-bao.ncl` execute replication and pass `lattice lint --strict` and `lattice sim --all-branches`
- THEN replication MUST verify the 16 KiB Bao root and signature over Iroh QUIC, pin the verified object digest into `/mantle/store/`, emit a deterministic receipt with non-empty `non_claims`, and execute with zero `scp` or Nix invocations.

#### Scenario: Bao root mismatch, unsigned artifact, `/nix/store/` target, ad-hoc `scp`, or hardcoded host path fails closed

r[kiln2.bao_cas.aspen_dag_sync_and_vcs_replication.rejected]
- GIVEN a replicated DAG or VCS payload whose bytes diverge from its pinned 16 KiB Bao root, lacks a valid Ed25519 signature, targets `/nix/store/` or an arbitrary non-`/mantle/store/` path, exceeds Aspen GC lease TTL bounds, omits `non_claims`, embeds a hardcoded host path, or attempts an ad-hoc `scp` / `bash` / `python3` transfer
- WHEN `scripts/aspen_dag_sync.nu`, `scripts/mantle_cas_bao.nu`, or `workflows/mantle-cas-bao.ncl` validation runs
- THEN replication MUST fail closed with non-zero exit without materializing unverified bytes into `/mantle/store/`.
