# Lattice-native Ouroboros Loop 2 (Autonomous Self-Healing) DAG for OnixResearch/kiln2.
#
# Evaluates fleet readiness, Cairn change selection, autonomous daemon constitutional brakes,
# Mantle-native workspace tests, Octet anti-theater guards, Cockpit DTO drift, and 16 KiB Bao/CAS
# envelope integrity with zero shell glue.
# Verified with:
#   lattice lint workflows/ouroboros-self-heal.ncl --strict
#   lattice plan workflows/ouroboros-self-heal.ncl
#   lattice sim workflows/ouroboros-self-heal.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-self-heal",
    description = "Ouroboros Loop 2: fleet readiness, Cairn selection, autonomous daemon constitutional gate, Mantle workspace tests, anti-theater, Cockpit DTO, and Bao CAS verification DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "inspect-fleet-readiness" 0 180,
    prelude.shell_node 2 "select-ready-cairn" 260 180,
    prelude.shell_node 3 "ouroboros-daemon-gate" 520 180,
    prelude.route_node 4 "route-autonomous" 780 180 "autonomous",
    prelude.shell_node 5 "mantle-workspace-verify" 1040 40,
    prelude.shell_node 6 "octet-anti-theater-check" 1040 140,
    prelude.shell_node 7 "cockpit-dto-drift-check" 1040 240,
    prelude.shell_node 8 "bao-cas-envelope-verify" 1040 340,
    prelude.merge_node 9 "merge-self-heal-settled" 1300 180 ["workspace_tests", "anti_theater", "cockpit_dto", "bao_cas_envelope"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 41, target = 50 },
    { source = 41, target = 60 },
    { source = 41, target = 70 },
    { source = 41, target = 80 },
    { source = 51, target = 90 },
    { source = 61, target = 91 },
    { source = 71, target = 92 },
    { source = 81, target = 93 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "kiln2 status",
    prelude.shell_cfg 2 60 "nu scripts/cairn_self_build.nu next",
    prelude.shell_cfg 3 60 "kiln2 ouroboros-daemon --change-id cairn-autonomous-ouroboros-daemon --channel ouroboros/cairn-cairn-autonomous-ouroboros-daemon --trusted-gen b3:1111111111111111111111111111111111111111111111111111111111111111 --candidate-gen b3:3333333333333333333333333333333333333333333333333333333333333333 --cairn-receipt b3:4444444444444444444444444444444444444444444444444444444444444444 --footprint crates/kiln-cli/ --changed crates/kiln-cli/src/ouroboros_daemon.rs --prior-attempts 0 --merge-safety-passed --contracts-verified --bao-attestation-verified --differential-parity-passed --rising-tide-promoted",
    prelude.cond_cfg 4 "autonomous" "json_eq:/outcome/status=\"landed_ready\"",
    prelude.shell_cfg 5 300 "nu scripts/mantle_shell.nu --exec cargo test --workspace --locked",
    prelude.shell_cfg 6 180 "nu checks/octet-anti-theater/test.nu",
    prelude.shell_cfg 7 60 "nu contracts/cockpit-gui-dto/test_drift.nu",
    prelude.shell_cfg 8 120 "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.merge_cfg 9 "settled" ["workspace_tests", "anti_theater", "cockpit_dto", "bao_cas_envelope"],
  ],
} | prelude.Workflow
