## Context

`aspen-compute-capacity-and-dag-sync` is a Wave 7 operational-fabric change depending on `aspen-job-dag-and-vcs-core-compiler`. Aspen ships two cluster-scale operational subsystems needed to eliminate manual host lists and ad-hoc SSH/SCP distribution from `kiln2`:
1. **Liquid Compute (`molten-compute-capacity` / `aspen-compute-agent.service`)**: publishes signed, bounded host capacity offers (CPU cores, memory MiB, scratch storage, cgroup v2 delegation availability, and lease TTL) and enforces deterministic reservation admission with automatic expiry.
2. **Native Content-Addressed DAG & CoW VCS Sync (`molten-dag-sync`, `molten-artifacts`, `aspen-vcs-gateway.service`)**: synchronizes immutable artifact DAGs and copy-on-write VCS snapshots over mutually authenticated Iroh QUIC streams with BLAKE3 / 16 KiB Bao verified streaming and deterministic store materialization.

Because `molten-compute-capacity`, `molten-dag-sync`, and `molten-artifacts` are `std` Aspen service crates depending on `redb`, `tokio`, and `molten-fabric-transport`, integrating them at the `deploy/`, `workflows/`, and `scripts/` operational boundary via Mantle Nickel contracts, Lattice DAGs, and pure Nushell invoking `molten` and `lattice` directly avoids polluting `kiln2`'s Cargo workspace (`<= 8` crates, `<= 12_000` shipped prod LOC, `0` CVEs, `deny.toml` `ignore = []`).

## Decisions

### Decision: Model Liquid Compute capacity offers and cgroup v2 reservations as Mantle-native Nickel contracts and pure-Nushell placement selectors

**Choice:** Author `deploy/aspen-compute-capacity.ncl` (evaluated in-process by `mantle eval --no-cache` with `nix_invocations_allowed = 0`, `store_prefix = "/mantle/store"`, and mandatory non-empty `non_claims`) defining strict contracts for `aspen-compute-agent.service` capacity offers, minimum drain/self-build resource floors, cgroup v2 reservation TTL bounds, and host eligibility predicates. Implement `scripts/aspen_compute_placement.nu` to query live offers from `molten` / `aspen-compute-agent.service`, filter out cordoned, stale, or under-provisioned hosts fail closed, reserve a bounded cgroup v2 slice before dispatch, and feed the selected destination into `workflows/host-drain-evacuate.ncl` and `workflows/cairn-self-build.ncl` (`scripts/cairn_self_build.nu`).

**Rationale:** Replacing static host names with live verified capacity offers prevents draining workloads or launching self-builds onto saturated or offline hosts, keeps cgroup v2 resource isolation deterministic, and preserves zero-Nix, zero-POSIX/Python, and zero-host-path hygiene.

### Decision: Replace ad-hoc `scp` transfers with Iroh QUIC `molten-dag-sync` + `aspen-vcs-gateway.service` pinned by 16 KiB Bao roots targeting `/mantle/store/`

**Choice:** Implement `scripts/aspen_dag_sync.nu` and update `scripts/mantle_cas_bao.nu`, `scripts/mantle_adopt_kiln2.nu`, and `workflows/mantle-cas-bao.ncl` to perform all binary, artifact, and CoW workspace replication via direct non-shell `molten` (`molten-dag-sync` / `molten-artifacts` / `aspen-vcs-gateway.service`) and `lattice pre-commit cas-share` / `cas-pull --require-signed --expected-bao-root <root>` invocations over Iroh QUIC. Enforce fixed 16 KiB Bao chunk geometry (`chunk_bytes = 16_384`), mandatory Ed25519 signature verification, bounded Aspen GC lease pinning (`1..=2_592_000` seconds), canonical `/mantle/store/` store prefix (rejecting `/nix/store/` and arbitrary paths), and explicit `non_claims` on every emitted replication receipt. Reject any `scp` binary invocation or unsigned/unpinned fallback fail closed.

**Rationale:** Ad-hoc `scp` transfers lack end-to-end 16 KiB Bao streaming verification, Ed25519 trust-root binding, and Aspen GC lease pinning, and often embed host-specific paths. Native Aspen DAG & CoW VCS replication over Iroh QUIC unifies artifact and workspace distribution under a single content-addressed, fail-closed security boundary.

### Decision: Keep Rust workspace crates untouched and verify all workflows with strict Lattice lint and branch simulation

**Choice:** Scope this change strictly to `deploy/`, `workflows/`, and `scripts/` without adding any Rust crates or modifying `Cargo.toml`/`deny.toml`. Gate every workflow edit on `lattice lint <workflow> --strict`, `lattice sim <workflow> --all-branches`, `mantle eval --no-cache`, and `nu scripts/vein_octet_precommit.nu all` (verifying zero shell-glue executables, zero `.py`/`.sh` files, zero hardcoded host paths, and `nix_invocations_allowed = 0`).

**Rationale:** Maintains `kiln2`'s strict 8-crate ceiling, `12_000` shipped prod LOC ceiling, and zero-CVE `deny.toml` (`ignore = []`) while proving workflow determinism and fail-closed branch coverage before Wave 8 live-cluster convergence.

## Risks / Trade-offs

- **Unreachable `aspen-compute-agent.service` or `aspen-vcs-gateway.service` during placement or sync**: Live services may be down or partitioned during maintenance. Mitigation: fail closed with structured diagnostic JSON and non-zero exit without falling back to static host lists or ad-hoc `scp`, while supporting deterministic offline contract-verification subcommands (`verify-contract`) that explicitly disclaim live host execution in `non_claims`.
- **Stale capacity offers or leaked cgroup v2 reservations**: A crashed self-build or interrupted drain could leave a reservation pinned. Mitigation: require bounded reservation TTLs (`aspen_lease_ttl_secs` / cgroup v2 lease expiry) and unconditional release traps in Nushell scripts, matching Kiln claim-hygiene rules.
- **Accidental host path or Nix reference leakage in deployment manifests or scripts**: Environment-specific paths could sneak into `deploy/` or `scripts/`. Mitigation: enforce `store_prefix = "/mantle/store"`, `nix_invocations_allowed = 0`, zero hardcoded user-home host path literals, and `lattice pre-commit hygiene --ban-host-paths --ban-secrets`.
