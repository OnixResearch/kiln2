# Lattice-native Ouroboros Loop 3 (Zero-Downtime Fleet Rollout) DAG for OnixResearch/kiln2.
#
# Enforces the non-substitutable multi-host Rising-Tide promotion gate before executing
# rolling host drain planning, Cockpit GUI projection emission, and triad attestation.
# Verified with:
#   lattice lint workflows/ouroboros-rollout.ncl --strict
#   lattice plan workflows/ouroboros-rollout.ncl
#   lattice sim workflows/ouroboros-rollout.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-rollout",
    description = "Ouroboros Loop 3: non-substitutable Rising-Tide multi-host gate, rolling zero-downtime host drain plan, Cockpit projection, and triad attestation DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "rising-tide-multi-host-gate" 0 180,
    prelude.route_node 2 "route-promoted" 260 180 "promoted",
    prelude.shell_node 3 "rolling-host-drain-plan" 520 180,
    prelude.shell_node 4 "emit-cockpit-projection" 780 100,
    prelude.shell_node 5 "triad-status-attestation" 780 260,
    prelude.merge_node 6 "merge-rollout-settled" 1040 180 ["cockpit_projection", "triad_status"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 31, target = 50 },
    { source = 41, target = 60 },
    { source = 51, target = 61 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh_physical_host --host aspen1=192.168.1.239:7781 --host aspen2=192.168.1.240:7781 --non-claim observation-not-external-proof --executable /mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2",
    prelude.cond_cfg 2 "promoted" "json_eq:/verdict/promoted=true",
    prelude.shell_cfg 3 60 "kiln2 drain-plan --host aspen1 --dest aspen2 --total-hosts 3 --raft-voters 3 --guest vm-01",
    prelude.shell_cfg 4 60 "kiln2 cockpit-contract",
    prelude.shell_cfg 5 60 "kiln2 triad-status",
    prelude.merge_cfg 6 "settled" ["cockpit_projection", "triad_status"],
  ],
} | prelude.Workflow
