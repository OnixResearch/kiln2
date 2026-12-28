# Lattice-native Ouroboros Loop 1 (Self-Hosting Bootstrap) DAG for OnixResearch/kiln2.
#
# Closes the stage-1 build -> stage-2 cross-verification -> constitutional gate ->
# triad attestation loop with zero POSIX shell glue.
# Verified with:
#   lattice lint workflows/ouroboros-bootstrap.ncl --strict
#   lattice plan workflows/ouroboros-bootstrap.ncl
#   lattice sim workflows/ouroboros-bootstrap.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-bootstrap",
    description = "Ouroboros Loop 1: stage-1 build, stage-2 cross-verification, constitutional gate, and triad attestation DAG for OnixResearch/kiln2.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "stage1-build-kiln2" 0 180,
    prelude.shell_node 2 "stage2-conformance" 260 60,
    prelude.shell_node 3 "stage2-differential-parity" 260 180,
    prelude.shell_node 4 "stage2-octet-anti-theater" 260 300,
    prelude.merge_node 5 "merge-stage2-verified" 520 180 ["conformance", "differential_parity", "anti_theater"],
    prelude.shell_node 6 "ouroboros-constitutional-gate" 780 180,
    prelude.route_node 7 "route-admitted" 1040 180 "admitted",
    prelude.shell_node 8 "triad-attestation" 1300 180,
    prelude.merge_node 9 "merge-bootstrap-settled" 1560 180 ["stage2_verified", "triad_attested"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 11, target = 30 },
    { source = 11, target = 40 },
    { source = 21, target = 50 },
    { source = 31, target = 51 },
    { source = 41, target = 52 },
    { source = 54, target = 60 },
    { source = 54, target = 90 },
    { source = 61, target = 70 },
    { source = 71, target = 80 },
    { source = 81, target = 91 },
  ],
  configs = [
    prelude.shell_cfg 1 300 "nu scripts/mantle_shell.nu --exec cargo build --bin kiln2 --locked",
    prelude.shell_cfg 2 300 "nu scripts/mantle_shell.nu --exec cargo test -p kiln-conformance --locked",
    prelude.shell_cfg 3 300 "nu scripts/mantle_shell.nu --exec cargo test -p kiln-conformance --test differential_shadow_parity --locked",
    prelude.shell_cfg 4 180 "nu checks/octet-anti-theater/test.nu",
    prelude.merge_cfg 5 "settled" ["conformance", "differential_parity", "anti_theater"],
    prelude.shell_cfg 6 60 "kiln2 ouroboros-check --channel ouroboros/bootstrap-candidate --trusted-gen b3:1111111111111111111111111111111111111111111111111111111111111111 --candidate-gen b3:2222222222222222222222222222222222222222222222222222222222222222 --changed crates/kiln-projections/src/views.rs --differential-parity-passed --rising-tide-promoted",
    prelude.cond_cfg 7 "admitted" "json_eq:/decision/status=\"autonomous_merge_admitted\"",
    prelude.shell_cfg 8 60 "kiln2 triad-status",
    prelude.merge_cfg 9 "settled" ["stage2_verified", "triad_attested"],
  ],
} | prelude.Workflow
