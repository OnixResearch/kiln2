# Lattice-native Ouroboros Loop 1 (Self-Hosting Bootstrap) DAG for OnixResearch/kiln2.
#
# Closes the stage-1 build -> stage-2 cross-verification + 16 KiB Bao/CAS envelope ->
# autonomous Cairn-Ouroboros daemon constitutional gate -> triad attestation loop with zero shell glue.
# Verified with:
#   lattice lint workflows/ouroboros-bootstrap.ncl --strict
#   lattice plan workflows/ouroboros-bootstrap.ncl
#   lattice sim workflows/ouroboros-bootstrap.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-bootstrap",
    description = "Ouroboros Loop 1: stage-1 build, stage-2 cross-verification + Bao CAS envelope, autonomous daemon constitutional gate, and triad attestation DAG for OnixResearch/kiln2.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "stage1-build-kiln2" 0 180,
    prelude.shell_node 2 "stage2-conformance" 260 40,
    prelude.shell_node 3 "stage2-differential-parity" 260 140,
    prelude.shell_node 4 "stage2-octet-anti-theater" 260 240,
    prelude.shell_node 5 "stage2-bao-cas-envelope" 260 340,
    prelude.merge_node 6 "merge-stage2-verified" 520 180 ["conformance", "differential_parity", "anti_theater", "bao_cas_envelope"],
    prelude.shell_node 7 "ouroboros-daemon-gate" 780 180,
    prelude.route_node 8 "route-admitted" 1040 180 "admitted",
    prelude.shell_node 9 "triad-attestation" 1300 180,
    prelude.merge_node 10 "merge-bootstrap-settled" 1560 180 ["stage2_verified", "triad_attested"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 11, target = 30 },
    { source = 11, target = 40 },
    { source = 11, target = 50 },
    { source = 21, target = 60 },
    { source = 31, target = 61 },
    { source = 41, target = 62 },
    { source = 51, target = 63 },
    { source = 65, target = 70 },
    { source = 65, target = 100 },
    { source = 71, target = 80 },
    { source = 81, target = 90 },
    { source = 91, target = 101 },
  ],
  configs = [
    prelude.shell_cfg 1 300 "nu scripts/mantle_shell.nu --exec cargo build --bin kiln2 --locked",
    prelude.shell_cfg 2 300 "nu scripts/mantle_shell.nu --exec cargo test -p kiln-conformance --locked",
    prelude.shell_cfg 3 300 "nu scripts/mantle_shell.nu --exec cargo test -p kiln-conformance --test differential_shadow_parity --locked",
    prelude.shell_cfg 4 180 "nu checks/octet-anti-theater/test.nu",
    prelude.shell_cfg 5 120 "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.merge_cfg 6 "settled" ["conformance", "differential_parity", "anti_theater", "bao_cas_envelope"],
    prelude.shell_cfg 7 60 "kiln2 ouroboros-daemon --change-id cairn-autonomous-ouroboros-daemon --channel ouroboros/cairn-cairn-autonomous-ouroboros-daemon --trusted-gen b3:1111111111111111111111111111111111111111111111111111111111111111 --candidate-gen b3:2222222222222222222222222222222222222222222222222222222222222222 --cairn-receipt b3:3333333333333333333333333333333333333333333333333333333333333333 --footprint crates/kiln-cli/ --changed crates/kiln-cli/src/ouroboros_daemon.rs --prior-attempts 0 --merge-safety-passed --contracts-verified --bao-attestation-verified --differential-parity-passed --rising-tide-promoted",
    prelude.cond_cfg 8 "admitted" "json_eq:/outcome/status=\"landed_ready\"",
    prelude.shell_cfg 9 60 "kiln2 triad-status",
    prelude.merge_cfg 10 "settled" ["stage2_verified", "triad_attested"],
  ],
} | prelude.Workflow
