# Lattice-native CI verification DAG for OnixResearch/kiln2.
#
# Bound to `contracts/ouroboros-contracts.ncl` (`OuroborosWorkflow`) with zero Nix,
# zero shell glue, and zero placeholder digests. Verifies 16 KiB Bao-verified,
# Ed25519-signed Valence + `lattice pre-commit proof-attest` bundles ahead of crate
# fan-out so proven crates/checks short-circuit deterministically while any digest,
# signature, trust-root, or revocation mismatch fails closed into full gate execution.
# Ban 5 negative-DENY, Vein/Octet seams, Lean axiom checks, Cairn, Mneme, and cargo-deny
# remain strictly non-bypassable.
# Verified with:
#   lattice lint workflows/ci-verify.ncl --strict
#   lattice plan workflows/ci-verify.ncl
#   lattice sim workflows/ci-verify.ncl --all-branches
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
    name = "kiln2-ci-verify",
    description = "Mantle-native, Aspen-backed, proof-carrying CI verification DAG with 16 KiB Bao + Ed25519 Valence/proof-attest short-circuiting, fail-closed full fallback, and non-bypassable Ban 5/Octet/Vein/Lean/deny gates.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-29T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "mantle-triad-devshell" 0 220,
    prelude.shell_node 2 "valence-proof-attest" 220 120,
    {
      id = 3,
      label = "route-proof-short-circuit",
      x = 440,
      y = 120,
      input_ports = [
        { id = 30, label = "value", type_tag = "string" },
      ],
      output_ports = [
        { id = 31, label = "short_circuit_proven", type_tag = "string" },
        { id = 32, label = "full_verify_fallback", type_tag = "string" },
      ],
    },
    prelude.shell_node 4 "short-circuit-bao-envelope" 700 20,
    prelude.shell_node 5 "no-std-cores" 700 100,
    prelude.shell_node 6 "workspace-tests-and-parity" 700 180,
    prelude.shell_node 7 "strict-clippy-and-audit" 700 260,
    prelude.shell_node 8 "vein-octet-and-formal" 440 320,
    prelude.shell_node 9 "cairn-validate" 440 400,
    prelude.shell_node 10 "mneme-check" 440 480,
    prelude.shell_node 11 "cargo-deny-zero-cve" 440 560,
    prelude.merge_node 12 "merge-ci-settled" 980 240 [
      "short_circuit_bao",
      "no_std",
      "tests",
      "clippy_audit",
      "formal",
      "cairn",
      "mneme",
      "deny_zero_cve",
    ],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 32, target = 50 },
    { source = 32, target = 60 },
    { source = 32, target = 70 },
    { source = 11, target = 80 },
    { source = 11, target = 90 },
    { source = 11, target = 100 },
    { source = 11, target = 110 },
    { source = 41, target = 120 },
    { source = 51, target = 121 },
    { source = 61, target = 122 },
    { source = 71, target = 123 },
    { source = 81, target = 124 },
    { source = 91, target = 125 },
    { source = 101, target = 126 },
    { source = 111, target = 127 },
  ],
  configs = [
    prelude.shell_cfg_env 1 60 mantle_ca_env "nu scripts/mantle_shell.nu --check",
    prelude.shell_cfg_env 2 90 mantle_ca_env "lattice pre-commit proof-attest --require-signed --workflow workflows/pre-commit.ncl --json",
    {
      node_id = 3,
      kind = "condition",
      command = "",
      cwd = [],
      env = [],
      secret_env = [],
      http_method = "",
      url = "",
      headers = [],
      body = [],
      file_operation = "",
      file_path = "",
      file_content = [],
      overwrite = false,
      allowed_roots = [],
      timeout_secs = 0,
      pipe_stdin = false,
      condition_branches = [
        { label = "short_circuit_proven", predicate = "json_eq:/verified=true" },
        { label = "full_verify_fallback", predicate = "json_eq:/verified=false" },
      ],
      merge_policy = "",
      merge_required_inputs = [],
    },
    prelude.shell_cfg_env 4 120 mantle_ca_env "nu scripts/mantle_cas_bao.nu verify-cas-envelope --json",
    prelude.shell_cfg_env 5 180 mantle_ca_env "nu scripts/mantle_shell.nu --exec --with-ca-wrapper cargo check -p kiln-domain -p kiln-aspen-actors --no-default-features --locked",
    prelude.shell_cfg_env 6 300 mantle_ca_env "nu scripts/mantle_shell.nu --exec --with-ca-wrapper cargo test --workspace --locked",
    prelude.shell_cfg_env 7 300 mantle_ca_env "nu scripts/mantle_shell.nu --exec --with-ca-wrapper cargo clippy --workspace --all-targets --locked -- -D warnings",
    prelude.shell_cfg 8 180 "nu scripts/vein_octet_precommit.nu all",
    prelude.shell_cfg 9 60 "cairn validate --root .",
    prelude.shell_cfg 10 60 "mneme check docs/architecture.mneme --strict --json",
    prelude.shell_cfg 11 60 "nu -c '^cargo deny check advisories; ^cargo deny check bans'",
    prelude.merge_cfg 12 "settled" [
      "short_circuit_bao",
      "no_std",
      "tests",
      "clippy_audit",
      "formal",
      "cairn",
      "mneme",
      "deny_zero_cve",
    ],
  ],
} | contracts.OuroborosWorkflow
