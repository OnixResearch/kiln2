# Lattice-native Cairn-Only Self-Build DAG for OnixResearch/kiln2.
#
# Enforces that kiln2 builds itself exclusively via verified Cairn changes under
# `ouroboros/cairn-*` channels: selects the next ready Cairn change, runs parallel
# full Vein+Octet and strict Cairn validation, evaluates the Cairn-only build gate,
# routes admitted changes, and emits seven-pillar triad status with zero shell glue.
# Verified with:
#   lattice lint workflows/cairn-self-build.ncl --strict
#   lattice plan workflows/cairn-self-build.ncl
#   lattice sim workflows/cairn-self-build.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-cairn-self-build",
    description = "7-wave Cairn-only self-build DAG: Cairn change selection, parallel Vein/Octet + strict Cairn validation, Cairn-only build gate, admission routing, and seven-pillar triad status.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "cairn-select-next" 0 180,
    prelude.shell_node 2 "vein-octet-full" 260 100,
    prelude.shell_node 3 "cairn-strict-validate" 260 260,
    prelude.merge_node 4 "merge-cairn-preflight" 520 180 ["vein_octet", "cairn_specs"],
    prelude.shell_node 5 "cairn-only-build-gate" 780 180,
    prelude.route_node 6 "route-cairn-admitted" 1040 180 "admitted",
    prelude.shell_node 7 "emit-seven-pillar-status" 1300 180,
    prelude.merge_node 8 "merge-cairn-self-build-settled" 1560 180 ["preflight_verified", "seven_pillar_status"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 11, target = 30 },
    { source = 21, target = 40 },
    { source = 31, target = 41 },
    { source = 43, target = 50 },
    { source = 43, target = 80 },
    { source = 51, target = 60 },
    { source = 61, target = 70 },
    { source = 71, target = 81 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "nu scripts/cairn_self_build.nu next",
    prelude.shell_cfg 2 180 "nu scripts/vein_octet_precommit.nu all",
    prelude.shell_cfg 3 60 "cairn validate --root . --strict",
    prelude.merge_cfg 4 "settled" ["vein_octet", "cairn_specs"],
    prelude.shell_cfg 5 60 "kiln2 cairn-build-gate --change-id wire-live-aspen-raft-transport --channel ouroboros/cairn-wire-live-aspen-raft-transport --trusted-gen b3:1111111111111111111111111111111111111111111111111111111111111111 --candidate-gen b3:2222222222222222222222222222222222222222222222222222222222222222 --cairn-receipt b3:3333333333333333333333333333333333333333333333333333333333333333 --footprint crates/kiln-aspen-actors/ --changed crates/kiln-aspen-actors/src/partitions.rs --merge-safety-passed --contracts-verified --differential-parity-passed --rising-tide-promoted",
    prelude.cond_cfg 6 "admitted" "json_eq:/admitted=true",
    prelude.shell_cfg 7 60 "kiln2 triad-status",
    prelude.merge_cfg 8 "settled" ["preflight_verified", "seven_pillar_status"],
  ],
} | prelude.Workflow
