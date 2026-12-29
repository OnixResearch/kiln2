# Lattice-native Cairn-Only Self-Build DAG for OnixResearch/kiln2.
#
# Enforces that kiln2 builds itself exclusively via verified Cairn changes under
# `ouroboros/cairn-*` channels: selects the next ready Cairn change, runs parallel
# full Vein+Octet, strict Cairn validation, 16 KiB Bao/CAS envelope verification,
# and live Aspen Liquid Compute cgroup v2 worker capacity placement, evaluates both
# `kiln2 cairn-build-gate` and `kiln2 ouroboros-daemon`, routes admitted cycles,
# and emits seven-pillar triad status with zero shell glue.
# Verified with:
#   lattice lint workflows/cairn-self-build.ncl --strict
#   lattice plan workflows/cairn-self-build.ncl
#   lattice sim workflows/cairn-self-build.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

{
  meta = {
    name = "kiln2-cairn-self-build",
    description = "Cairn-only autonomous Ouroboros self-build DAG: Cairn selection, parallel Vein/Octet + strict Cairn + Bao CAS + Aspen Liquid Compute capacity placement, Cairn build gate + Ouroboros daemon cycle, admission routing, and seven-pillar triad status.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-29T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "cairn-select-next" 0 180,
    prelude.shell_node 2 "vein-octet-full" 260 40,
    prelude.shell_node 3 "cairn-strict-validate" 260 140,
    prelude.shell_node 4 "bao-cas-envelope-verify" 260 240,
    prelude.shell_node 5 "aspen-compute-capacity-select" 260 340,
    prelude.merge_node 6 "merge-cairn-preflight" 520 180 ["vein_octet", "cairn_specs", "bao_cas_envelope", "aspen_compute_capacity"],
    prelude.shell_node 7 "cairn-only-build-gate" 780 180,
    prelude.shell_node 8 "ouroboros-daemon-cycle" 1040 180,
    prelude.route_node 9 "route-daemon-admitted" 1300 180 "admitted",
    prelude.shell_node 10 "emit-seven-pillar-status" 1560 180,
    prelude.merge_node 11 "merge-cairn-self-build-settled" 1820 180 ["preflight_verified", "seven_pillar_status"],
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
    { source = 65, target = 110 },
    { source = 71, target = 80 },
    { source = 81, target = 90 },
    { source = 91, target = 100 },
    { source = 101, target = 111 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "nu scripts/cairn_self_build.nu next",
    prelude.shell_cfg 2 180 "nu scripts/vein_octet_precommit.nu all",
    prelude.shell_cfg 3 60 "cairn validate --root . --strict",
    prelude.shell_cfg 4 120 "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.shell_cfg 5 60 "nu scripts/cairn_self_build.nu select-worker",
    prelude.merge_cfg 6 "settled" ["vein_octet", "cairn_specs", "bao_cas_envelope", "aspen_compute_capacity"],
    prelude.shell_cfg 7 60 "nu scripts/cairn_self_build.nu live-gate cairn-build-gate",
    prelude.shell_cfg 8 60 "nu scripts/cairn_self_build.nu live-gate ouroboros-daemon",
    prelude.cond_cfg 9 "admitted" "json_eq:/outcome/status=\"landed_ready\"",
    prelude.shell_cfg 10 60 "kiln2 triad-status",
    prelude.merge_cfg 11 "settled" ["preflight_verified", "seven_pillar_status"],
  ],
} | contracts.OuroborosWorkflow
