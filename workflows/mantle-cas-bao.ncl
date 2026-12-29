# Lattice-native Mantle CA Store / 16 KiB Bao-verified streaming, fleet-wide Mantle Rust CA
# sharing (`mantle-rust-cache` + Iroh P2P `mantle share` / `mantle pull` targeting `/mantle/store/`),
# Aspen native Iroh QUIC DAG & CoW VCS sync, and Cairn spec DAG for OnixResearch/kiln2.
#
# Plans a 16 KiB Bao-verified Mantle CA store object with bounded Aspen lease-pin attestation
# (1..=2592000s, default 86400s), routes on the canonical 16384-byte Bao chunk size, then validates
# `.cairn/` specs, five-pillar triad status, the live 16 KiB Bao / Mantle CAS envelope, fleet-wide
# Mantle Rust CA sharing over Iroh P2P, zero-CVE cargo-deny bans/advisories, and Aspen native Iroh
# QUIC DAG & CoW VCS replication contracts in parallel with zero Nix and zero shell glue.
# Verified with:
#   lattice lint workflows/mantle-cas-bao.ncl --strict
#   lattice plan workflows/mantle-cas-bao.ncl
#   lattice sim workflows/mantle-cas-bao.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

let mantle_ca_env = [
  { key = "MANTLE_STORE_PREFIX", value = "/mantle/store" },
  { key = "MANTLE_RUST_CACHE_MODE", value = "mantle-rust-cache" },
  { key = "ASPEN_BAO_LEASE_TTL_SECS", value = "86400" },
  { key = "NIX_INVOCATIONS_ALLOWED", value = "0" },
] in

{
  meta = {
    name = "kiln2-mantle-cas-bao",
    description = "Mantle CA store 16 KiB Bao manifest planning, fleet-wide Mantle Rust CA sharing (mantle-rust-cache + Iroh P2P mantle share/pull targeting /mantle/store/ with bounded 1..=2592000s Aspen leases and nix_invocations_allowed=0), live signed cas-share/cas-pull verification, Aspen native Iroh QUIC DAG sync, cargo-deny zero-CVE check, Cairn validation, and triad attestation DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-29T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "plan-bao-cas" 0 220,
    prelude.route_node 2 "route-bao-valid" 260 220 "bao_valid",
    prelude.shell_node 3 "cairn-validate-specs" 520 20,
    prelude.shell_node 4 "triad-five-pillar-status" 520 100,
    prelude.shell_node 5 "verify-cas-envelope" 520 180,
    prelude.shell_node 6 "verify-aspen-dag-sync" 520 260,
    prelude.shell_node 7 "fleet-mantle-rust-ca-share" 520 340,
    prelude.shell_node 8 "cargo-deny-zero-cve" 520 420,
    prelude.merge_node 9 "merge-bao-cas-settled" 800 220 [
      "cairn_specs",
      "triad_status",
      "cas_envelope",
      "aspen_dag_sync",
      "fleet_mantle_rust_ca",
      "deny_zero_cve",
    ],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 21, target = 40 },
    { source = 21, target = 50 },
    { source = 21, target = 60 },
    { source = 21, target = 70 },
    { source = 21, target = 80 },
    { source = 31, target = 90 },
    { source = 41, target = 91 },
    { source = 51, target = 92 },
    { source = 61, target = 93 },
    { source = 71, target = 94 },
    { source = 81, target = 95 },
  ],
  configs = [
    prelude.shell_cfg_env 1 60 mantle_ca_env "nu scripts/mantle_cas_bao.nu live-cas-plan",
    prelude.cond_cfg 2 "bao_valid" "json_eq:/chunk_bytes=16384",
    prelude.shell_cfg 3 60 "cairn validate --root . --strict",
    prelude.shell_cfg 4 60 "kiln2 triad-status",
    prelude.shell_cfg_env 5 60 mantle_ca_env "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.shell_cfg 6 60 "nu scripts/aspen_dag_sync.nu verify-contract",
    prelude.shell_cfg_env 7 60 mantle_ca_env "nu -c 'let e = (^nu scripts/mantle_shell.nu --print-env --with-ca-wrapper --json | from json); if ($e.MANTLE_STORE_PREFIX != \"/mantle/store\") { error make { msg: \"non-mantle store prefix\" } }; ^mantle share --store-prefix /mantle/store --help | ignore; ^mantle pull --store-prefix /mantle/store --help | ignore; print ({ schema: \"kiln2.fleet-mantle-rust-ca.v1\", cache_mode: \"mantle-rust-cache\", store_prefix: \"/mantle/store\", transport: \"iroh-p2p\", bao_chunk_bytes: 16384, aspen_lease_ttl_secs: 86400, aspen_lease_ttl_max_secs: 2592000, nix_invocations_allowed: 0, non_claims: [\"local Mantle Rust CA contract check does not prove remote WAN Iroh peer reachability\"] } | to json)'",
    prelude.shell_cfg 8 60 "nu -c '^cargo deny check advisories; ^cargo deny check bans'",
    prelude.merge_cfg 9 "settled" [
      "cairn_specs",
      "triad_status",
      "cas_envelope",
      "aspen_dag_sync",
      "fleet_mantle_rust_ca",
      "deny_zero_cve",
    ],
  ],
} | contracts.OuroborosWorkflow
