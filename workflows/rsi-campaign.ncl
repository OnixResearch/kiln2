# Lattice-native Anti-Goodhart RSI Campaign DAG for OnixResearch/kiln2.
#
# Runs Mneme strict architecture verification, parallel Cockpit Kamacite DTO drift
# and Cairn specification checks, the non-substitutable anti-Goodhart RSI promotion gate,
# conditional promotion routing, and seven-pillar triad status attestation with zero shell glue.
# Verified with:
#   lattice lint workflows/rsi-campaign.ncl --strict
#   lattice plan workflows/rsi-campaign.ncl
#   lattice sim workflows/rsi-campaign.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-rsi-campaign",
    description = "Anti-Goodhart RSI campaign DAG: Mneme architecture check, Cockpit Kamacite DTO drift, Cairn spec validation, RSI promotion gate, and seven-pillar triad status.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "mneme-architecture-check" 0 180,
    prelude.shell_node 2 "cockpit-kamacite-dto" 260 100,
    prelude.shell_node 3 "cairn-spec-validate" 260 260,
    prelude.merge_node 4 "merge-preflight" 520 180 ["cockpit_dto", "cairn_specs"],
    prelude.shell_node 5 "rsi-anti-goodhart-gate" 780 180,
    prelude.route_node 6 "route-rsi-promoted" 1040 180 "promoted",
    prelude.shell_node 7 "emit-seven-pillar-status" 1300 180,
    prelude.merge_node 8 "merge-rsi-settled" 1560 180 ["preflight_verified", "seven_pillar_status"],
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
    prelude.shell_cfg 1 60 "mneme check docs/architecture.mneme --strict --json",
    prelude.shell_cfg 2 60 "nu contracts/cockpit-gui-dto/test_drift.nu",
    prelude.shell_cfg 3 60 "cairn validate --root .",
    prelude.merge_cfg 4 "settled" ["cockpit_dto", "cairn_specs"],
    prelude.shell_cfg 5 60 "kiln2 rsi-gate --campaign-tag rsi-01 --channel ouroboros/rsi-01 --trusted-gen b3:1111111111111111111111111111111111111111111111111111111111111111 --candidate-gen b3:2222222222222222222222222222222222222222222222222222222222222222 --changed crates/kiln-projections/src/views.rs --holdout-bao-root b3:3333333333333333333333333333333333333333333333333333333333333333 --stage1-bao-root b3:4444444444444444444444444444444444444444444444444444444444444444 --stage2-bao-root b3:4444444444444444444444444444444444444444444444444444444444444444 --baseline-loc 11500 --candidate-loc 11400 --baseline-p95 450 --candidate-p95 400 --octet-no-weaker-drift --sealed-holdout-passed --differential-parity-passed --rising-tide-promoted",
    prelude.cond_cfg 6 "promoted" "json_eq:/promoted=true",
    prelude.shell_cfg 7 60 "kiln2 triad-status",
    prelude.merge_cfg 8 "settled" ["preflight_verified", "seven_pillar_status"],
  ],
} | prelude.Workflow
