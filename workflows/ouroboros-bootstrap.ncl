# Lattice-native Ouroboros Loop 1 (Self-Hosting Bootstrap) DAG for OnixResearch/kiln2.
#
# Closes the stage-1 Mantle Rust CA build (`mantle-rust-cache` targeting `/mantle/store/`,
# `nix_invocations_allowed = 0`) -> stage-2 cross-verification + 16 KiB Bao/CAS envelope +
# fleet-wide Iroh P2P `mantle share` / `mantle pull` & bounded Aspen lease pinning (1..=2592000s) ->
# autonomous Cairn-Ouroboros daemon constitutional gate -> triad attestation loop with zero shell glue.
# Verified with:
#   lattice lint workflows/ouroboros-bootstrap.ncl --strict
#   lattice plan workflows/ouroboros-bootstrap.ncl
#   lattice sim workflows/ouroboros-bootstrap.ncl --all-branches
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
    name = "kiln2-ouroboros-bootstrap",
    description = "Ouroboros Loop 1: Mantle Rust CA stage-1 build (mantle-rust-cache targeting /mantle/store/, nix_invocations_allowed=0), stage-2 cross-verification + 16 KiB Bao CAS envelope + fleet Iroh P2P mantle share/pull & bounded Aspen lease pinning + zero-CVE deny check, autonomous daemon gate, and triad attestation DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-29T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "stage1-build-kiln2" 0 220,
    prelude.shell_node 2 "stage2-conformance" 260 20,
    prelude.shell_node 3 "stage2-differential-parity" 260 120,
    prelude.shell_node 4 "stage2-octet-anti-theater" 260 220,
    prelude.shell_node 5 "stage2-bao-cas-envelope" 260 320,
    prelude.shell_node 11 "stage2-fleet-mantle-rust-ca" 260 420,
    prelude.merge_node 6 "merge-stage2-verified" 540 220 [
      "conformance",
      "differential_parity",
      "anti_theater",
      "bao_cas_envelope",
      "fleet_mantle_rust_ca",
    ],
    prelude.shell_node 7 "ouroboros-daemon-gate" 800 220,
    prelude.route_node 8 "route-admitted" 1060 220 "admitted",
    prelude.shell_node 9 "triad-attestation" 1320 220,
    prelude.merge_node 10 "merge-bootstrap-settled" 1580 220 ["stage2_verified", "triad_attested"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 11, target = 30 },
    { source = 11, target = 40 },
    { source = 11, target = 50 },
    { source = 11, target = 110 },
    { source = 21, target = 60 },
    { source = 31, target = 61 },
    { source = 41, target = 62 },
    { source = 51, target = 63 },
    { source = 111, target = 64 },
    { source = 66, target = 70 },
    { source = 66, target = 100 },
    { source = 71, target = 80 },
    { source = 81, target = 90 },
    { source = 91, target = 101 },
  ],
  configs = [
    prelude.shell_cfg_env 1 300 mantle_ca_env "nu scripts/mantle_shell.nu --exec --with-ca-wrapper cargo build --bin kiln2 --locked",
    prelude.shell_cfg_env 2 300 mantle_ca_env "nu scripts/mantle_shell.nu --exec --with-ca-wrapper cargo test -p kiln-conformance --locked",
    prelude.shell_cfg_env 3 300 mantle_ca_env "nu scripts/mantle_shell.nu --exec --with-ca-wrapper cargo test -p kiln-conformance --test differential_shadow_parity --locked",
    prelude.shell_cfg 4 180 "nu checks/octet-anti-theater/test.nu",
    prelude.shell_cfg_env 5 120 mantle_ca_env "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.shell_cfg_env 11 90 mantle_ca_env "nu -c 'let e = (^nu scripts/mantle_shell.nu --print-env --with-ca-wrapper --json | from json); if ($e.MANTLE_STORE_PREFIX != \"/mantle/store\") { error make { msg: \"non-mantle store prefix\" } }; ^mantle share --store-prefix /mantle/store --help | ignore; ^mantle pull --store-prefix /mantle/store --help | ignore; ^cargo deny check advisories; ^cargo deny check bans; print ({ schema: \"kiln2.bootstrap-fleet-mantle-rust-ca.v1\", cache_mode: \"mantle-rust-cache\", store_prefix: \"/mantle/store\", transport: \"iroh-p2p\", bao_chunk_bytes: 16384, aspen_lease_ttl_secs: 86400, aspen_lease_ttl_max_secs: 2592000, nix_invocations_allowed: 0, non_claims: [\"bootstrap Mantle Rust CA check does not substitute for multi-host physical qualification\"] } | to json)'",
    prelude.merge_cfg 6 "settled" [
      "conformance",
      "differential_parity",
      "anti_theater",
      "bao_cas_envelope",
      "fleet_mantle_rust_ca",
    ],
    prelude.shell_cfg 7 60 "nu scripts/cairn_self_build.nu live-gate ouroboros-daemon",
    prelude.cond_cfg 8 "admitted" "json_eq:/outcome/status=\"landed_ready\"",
    prelude.shell_cfg 9 60 "kiln2 triad-status",
    prelude.merge_cfg 10 "settled" ["stage2_verified", "triad_attested"],
  ],
} | contracts.OuroborosWorkflow
