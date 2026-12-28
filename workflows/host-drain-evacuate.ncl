# Lattice-native zero-downtime host drain & Rising-Tide promotion gate DAG for OnixResearch/kiln2.
#
# Verified with:
#   lattice lint workflows/host-drain-evacuate.ncl --strict
#   lattice plan workflows/host-drain-evacuate.ncl
#   lattice sim workflows/host-drain-evacuate.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-host-drain-evacuate",
    description = "Zero-downtime FDB/Raft host drain and non-substitutable Rising-Tide qualification DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "plan-host-drain" 0 160,
    prelude.shell_node 2 "rising-tide-gate" 260 160,
    prelude.route_node 3 "route-promoted" 500 160 "promoted",
    prelude.shell_node 4 "verify-aspen-raft-quorum" 760 100,
    prelude.shell_node 5 "emit-cockpit-projection" 760 240,
    prelude.merge_node 6 "merge-drain-ready" 1020 160 ["raft_quorum", "cockpit"],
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
    prelude.shell_cfg 1 60 "kiln2 drain-plan --host aspen1 --dest aspen2 --total-hosts 3 --raft-voters 3 --guest vm-01",
    prelude.shell_cfg 2 60 "kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh_physical_host --host aspen1=192.168.1.239:7781 --host aspen2=192.168.1.240:7781 --non-claim observation-not-external-proof --executable /mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2",
    prelude.cond_cfg 3 "promoted" "json_eq:/verdict/promoted=true",
    prelude.shell_cfg 4 60 "kiln2 status",
    prelude.shell_cfg 5 60 "kiln2 cockpit-contract",
    prelude.merge_cfg 6 "settled" ["raft_quorum", "cockpit"],
  ],
} | prelude.Workflow
