# Lattice-native Ouroboros Loop 3 (Zero-Downtime Fleet Rollout) DAG for OnixResearch/kiln2.
#
# Enforces the non-substitutable multi-host Rising-Tide promotion gate, 16 KiB Bao/CAS envelope
# verification, and autonomous Cairn-Ouroboros daemon constitutional gate before executing
# rolling host drain planning, Cockpit GUI projection emission, and triad attestation.
# Verified with:
#   lattice lint workflows/ouroboros-rollout.ncl --strict
#   lattice plan workflows/ouroboros-rollout.ncl
#   lattice sim workflows/ouroboros-rollout.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-rollout",
    description = "Ouroboros Loop 3: non-substitutable Rising-Tide multi-host gate, Bao CAS envelope verification, autonomous daemon gate, rolling host drain plan, Cockpit projection, triad attestation, autonomous speculative dispatch, and merge-train batch-plan DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2027-01-01T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "rising-tide-multi-host-gate" 0 180,
    prelude.route_node 2 "route-promoted" 260 180 "promoted",
    prelude.shell_node 3 "bao-cas-envelope-verify" 520 180,
    prelude.shell_node 4 "ouroboros-daemon-rollout-gate" 780 180,
    prelude.route_node 5 "route-daemon-admitted" 1040 180 "admitted",
    prelude.shell_node 6 "rolling-host-drain-plan" 1300 180,
    prelude.shell_node 7 "emit-cockpit-projection" 1560 80,
    prelude.shell_node 8 "triad-status-attestation" 1560 180,
    prelude.shell_node 10 "autonomous-speculative-dispatch" 1560 280,
    prelude.shell_node 11 "merge_train_batch_plan" 1560 380,
    prelude.shell_node 12 "host_preflight_gate" 1560 480,
    prelude.route_node 13 "route-host-preflight-ok" 1820 480 "preflight_ok",
    prelude.merge_node 9 "merge-rollout-settled" 2080 180 ["cockpit_projection", "triad_status", "speculative_dispatch", "merge_train_batch_plan", "host_preflight_gate"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 41, target = 50 },
    { source = 51, target = 60 },
    { source = 61, target = 70 },
    { source = 61, target = 80 },
    { source = 61, target = 100 },
    { source = 61, target = 110 },
    { source = 61, target = 120 },
    { source = 71, target = 90 },
    { source = 81, target = 91 },
    { source = 101, target = 92 },
    { source = 111, target = 93 },
    { source = 121, target = 130 },
    { source = 131, target = 94 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh_physical_host --host aspen1=192.168.1.239:7781 --host aspen2=192.168.1.240:7781 --non-claim observation-not-external-proof --executable /mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2",
    prelude.cond_cfg 2 "promoted" "json_eq:/verdict/promoted=true",
    prelude.shell_cfg 3 120 "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.shell_cfg 4 60 "nu scripts/cairn_self_build.nu live-gate ouroboros-daemon",
    prelude.cond_cfg 5 "admitted" "json_eq:/outcome/status=\"landed_ready\"",
    prelude.shell_cfg 6 60 "kiln2 drain-plan --host aspen1 --dest aspen2 --total-hosts 3 --raft-voters 3 --guest vm-01",
    prelude.shell_cfg 7 60 "kiln2 cockpit-contract",
    prelude.shell_cfg 8 60 "kiln2 triad-status",
    prelude.shell_cfg 10 90 "nu scripts/kiln2_autonomous_loop.nu dispatch-ready --max 3 --json",
    prelude.shell_cfg 11 60 "nu scripts/kiln2_merge_train.nu batch-plan --max-batch 8 --json",
    prelude.shell_cfg 12 60 "nu scripts/kiln2_host_preflight.nu check --fail-on-blocker --json",
    prelude.cond_cfg 13 "preflight_ok" "json_eq:/ok=true",
    prelude.merge_cfg 9 "settled" ["cockpit_projection", "triad_status", "speculative_dispatch", "merge_train_batch_plan", "host_preflight_gate"],
  ],
} | contracts.OuroborosWorkflow
