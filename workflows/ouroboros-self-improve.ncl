# Lattice-native Ouroboros Loop 4 (Reactive Self-Improvement Closed Loop) DAG for OnixResearch/kiln2.
#
# Telemetry -> Cairn intake -> speculative worker -> adversarial critic -> human Ban-5 approval gate ->
# merge-train land -> Mantle adopt with TPM2 attestation -> QUIC FastCDC delta push -> metric-gated
# canary on aspen3 (zero SSH, automatic QUIC rollback) -> metric-gated leader rollout on britton-desktop
# (automatic prev-gen rollback) -> 13-feature self-host verification.
#
# The Ban-5 gate only observes live GET /v1/changes state; it never approves. The route node after it
# passes only when at least one approved_ban5 Change Request exists, so an idle fleet ends the run at
# the gate. Store paths flow between adopt, push and rollout nodes through the driver's cycle-context
# file (scripts/kiln2_ouroboros_train.nu run-step), not through shell glue.
# Verified with:
#   lattice lint workflows/ouroboros-self-improve.ncl --strict
#   lattice plan workflows/ouroboros-self-improve.ncl
#   lattice sim workflows/ouroboros-self-improve.ncl --all-branches
#   nu scripts/kiln2_ouroboros_train.nu run-lattice-dag --json
let prelude = import "./pre-commit-prelude.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

{
  meta = {
    name = "kiln2-ouroboros-self-improve",
    description = "Ouroboros Loop 4: Cairn intake, speculative worker, adversarial critic, Ban-5 approval gate, merge-train land, Mantle TPM2 adopt, QUIC delta push, metric-gated aspen3 canary, metric-gated leader rollout, and 13-feature self-host verification DAG.",
    created = "2027-01-01T00:00:00Z",
    modified = "2027-01-02T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "cairn-intake" 0 220,
    prelude.shell_node 2 "speculative-worker" 260 220,
    prelude.shell_node 3 "adversarial-critic" 520 220,
    prelude.shell_node 4 "ban5-approval-gate" 780 220,
    prelude.route_node 5 "route-ban5-approved" 1040 220 "approved",
    prelude.shell_node 6 "merge-train-land" 1300 220,
    prelude.shell_node 7 "mantle-adopt-tpm2" 1560 220,
    prelude.shell_node 8 "quic-delta-push" 1820 220,
    prelude.shell_node 9 "canary-aspen3-metric-gate" 2080 220,
    prelude.shell_node 10 "leader-desktop-rollout" 2340 220,
    prelude.shell_node 11 "self-host-verify-13" 2600 220,
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 31, target = 40 },
    { source = 41, target = 50 },
    { source = 51, target = 60 },
    { source = 61, target = 70 },
    { source = 71, target = 80 },
    { source = 81, target = 90 },
    { source = 91, target = 100 },
    { source = 101, target = 110 },
  ],
  configs = [
    prelude.shell_cfg 1 120 "nu scripts/kiln2_ouroboros_train.nu auto-seed-cairn --dry-run --json",
    prelude.shell_cfg 2 90 "nu scripts/kiln2_autonomous_loop.nu dispatch-ready --max 3 --json",
    prelude.shell_cfg 3 180 "nu scripts/kiln2_critic.nu review --json",
    prelude.shell_cfg 4 60 "nu scripts/kiln2_ouroboros_train.nu on-ban5-approved --dry-run --json",
    prelude.cond_cfg 5 "approved" "json_eq:/triggered=true",
    prelude.shell_cfg 6 120 "nu scripts/kiln2_merge_train.nu land-approved --json",
    prelude.shell_cfg 7 1800 "nu scripts/kiln2_ouroboros_train.nu run-step --id mantle-adopt-pin --hw-kind tpm2 --json",
    prelude.shell_cfg 8 600 "nu scripts/kiln2_ouroboros_train.nu run-step --id deploy-delta --json",
    prelude.shell_cfg 9 300 "nu scripts/kiln2_ouroboros_train.nu run-step --id canary-aspen3-metric-gate --json",
    prelude.shell_cfg 10 300 "nu scripts/kiln2_ouroboros_train.nu run-step --id leader-desktop-rollout --json",
    prelude.shell_cfg 11 900 "nu scripts/kiln2_self_host_verify.nu verify --json",
  ],
} | contracts.OuroborosWorkflow
