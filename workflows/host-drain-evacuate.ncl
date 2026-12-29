# Lattice-native zero-downtime host drain, Aspen Liquid Compute capacity placement,
# and Rising-Tide promotion gate DAG for OnixResearch/kiln2.
#
# Verified with:
#   lattice lint workflows/host-drain-evacuate.ncl --strict
#   lattice plan workflows/host-drain-evacuate.ncl
#   lattice sim workflows/host-drain-evacuate.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

{
  meta = {
    name = "kiln2-host-drain-evacuate",
    description = "Zero-downtime FDB/Raft host drain with live Aspen Liquid Compute capacity selection, bounded cgroup v2 reservation, and non-substitutable Rising-Tide qualification DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-29T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "aspen-capacity-select" 0 160,
    prelude.route_node 2 "route-capacity-admitted" 240 160 "capacity_admitted",
    prelude.shell_node 3 "plan-host-drain-reservation" 480 160,
    prelude.shell_node 4 "rising-tide-gate" 720 160,
    prelude.route_node 5 "route-promoted" 960 160 "promoted",
    prelude.shell_node 6 "verify-aspen-raft-quorum" 1220 100,
    prelude.shell_node 7 "emit-cockpit-projection" 1220 240,
    prelude.merge_node 8 "merge-drain-ready" 1480 160 ["raft_quorum", "cockpit"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 41, target = 50 },
    { source = 51, target = 60 },
    { source = 51, target = 70 },
    { source = 61, target = 80 },
    { source = 71, target = 81 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "nu scripts/aspen_compute_placement.nu select-destination --profile host_drain_evacuate",
    prelude.cond_cfg 2 "capacity_admitted" "json_eq:/admitted=true",
    prelude.shell_cfg 3 60 "nu scripts/aspen_compute_placement.nu plan-reservation --profile host_drain_evacuate",
    prelude.shell_cfg 4 60 "kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh_physical_host --host aspen1=192.168.1.239:7781 --host aspen2=192.168.1.240:7781 --non-claim observation-not-external-proof --executable /mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2",
    prelude.cond_cfg 5 "promoted" "json_eq:/verdict/promoted=true",
    prelude.shell_cfg 6 60 "kiln2 status",
    prelude.shell_cfg 7 60 "kiln2 cockpit-contract",
    prelude.merge_cfg 8 "settled" ["raft_quorum", "cockpit"],
  ],
} | contracts.OuroborosWorkflow
