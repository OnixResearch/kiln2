# Lattice-native Ouroboros Loop 2 (Autonomous Self-Healing) DAG for OnixResearch/kiln2.
#
# Evaluates fleet readiness, constitutional fuel/channel/TCB brakes, Mantle-native workspace
# tests, Octet anti-theater guards, and Cockpit DTO drift with zero POSIX shell glue.
# Verified with:
#   lattice lint workflows/ouroboros-self-heal.ncl --strict
#   lattice plan workflows/ouroboros-self-heal.ncl
#   lattice sim workflows/ouroboros-self-heal.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-self-heal",
    description = "Ouroboros Loop 2: fleet readiness, constitutional fuel/channel/TCB gate, Mantle workspace tests, and anti-theater/DTO verification DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "inspect-fleet-readiness" 0 180,
    prelude.shell_node 2 "ouroboros-constitutional-gate" 260 180,
    prelude.route_node 3 "route-autonomous" 520 180 "autonomous",
    prelude.shell_node 4 "mantle-workspace-verify" 780 60,
    prelude.shell_node 5 "octet-anti-theater-check" 780 180,
    prelude.shell_node 6 "cockpit-dto-drift-check" 780 300,
    prelude.merge_node 7 "merge-self-heal-settled" 1040 180 ["workspace_tests", "anti_theater", "cockpit_dto"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 31, target = 50 },
    { source = 31, target = 60 },
    { source = 41, target = 70 },
    { source = 51, target = 71 },
    { source = 61, target = 72 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "kiln2 status",
    prelude.shell_cfg 2 60 "kiln2 ouroboros-check --channel ouroboros/self-heal-candidate --trusted-gen b3:1111111111111111111111111111111111111111111111111111111111111111 --candidate-gen b3:3333333333333333333333333333333333333333333333333333333333333333 --changed crates/kiln-projections/src/views.rs --prior-attempts 0 --differential-parity-passed --rising-tide-promoted",
    prelude.cond_cfg 3 "autonomous" "json_eq:/decision/status=\"autonomous_merge_admitted\"",
    prelude.shell_cfg 4 300 "nu scripts/mantle_shell.nu --exec cargo test --workspace --locked",
    prelude.shell_cfg 5 180 "nu checks/octet-anti-theater/test.nu",
    prelude.shell_cfg 6 60 "nu contracts/cockpit-gui-dto/test_drift.nu",
    prelude.merge_cfg 7 "settled" ["workspace_tests", "anti_theater", "cockpit_dto"],
  ],
} | prelude.Workflow
