# Lattice Durable Agent Orchestration Definition for OnixResearch/kiln2 Aspen Ouroboros (Waves 6-10).
#
# Wires Wave 10b (`deploy/factory-hil-pipeline.ncl` + `deploy/factory-hil-canary.ncl`) under
# `contracts/ouroboros-contracts.ncl` so every production-bound Cairn candidate passes
# non-substitutable Track A (`deterministic_chaoscontrol_vm`) and Track B (`fresh_physical_host >= 2`,
# `/mantle/store` static musl, `nix_invocations_allowed = 0`, automatic `onix activate --rollback`).
#
# Validated and started directly by Lattice (zero interactive shell orchestration):
#   lattice -c ~/.local/share/kiln2/lattice/config.ncl orchestration validate deploy/ouroboros-orchestration.ncl
#   lattice -c ~/.local/share/kiln2/lattice/config.ncl orchestration start --actor brittonr deploy/ouroboros-orchestration.ncl --output json
let contracts = import "../contracts/ouroboros-contracts.ncl" in
let hil_canary = import "./factory-hil-canary.ncl" in
let hil_pipeline = import "./factory-hil-pipeline.ncl" in

let NonEmptyArray =
  std.contract.from_predicate (fun arr => std.is_array arr && std.array.length arr > 0)
in

let WorkflowRevision = {
  workflow_name | contracts.NonEmptyCleanString,
  content_hash | contracts.NonPlaceholderHex64,
} in
let BudgetDimensions = {
  rounds | Bool,
  agent_invocations | Bool,
  tokens | Bool,
  monetary_microunits | Bool,
  duration_millis | Bool,
} in
let BudgetVector = {
  rounds | Number,
  agent_invocations | Number,
  tokens | Number,
  monetary_microunits | Number,
  duration_millis | Number,
} in
let BudgetPolicy = {
  enforced | BudgetDimensions,
  limits | BudgetVector,
  per_round_upper_bound | BudgetVector,
} in
let AuthorityPolicy = { approvers | contracts.NonEmptyCleanStringArray } in
let TriggerBinding = { trigger_id | contracts.NonEmptyCleanString, kind | contracts.NonEmptyCleanString } in
let RedactionPolicy = { retain_safe_summaries | Bool } in
let OrchestrationDefinition = {
  schema_version | Number,
  id | contracts.NonEmptyCleanString,
  objective | contracts.NonEmptyCleanString,
  workflow | WorkflowRevision,
  completion | contracts.NonEmptyCleanString,
  retry | optional | contracts.CircuitBreakerRetry,
  budgets | BudgetPolicy,
  authority | AuthorityPolicy,
  triggers | Array TriggerBinding | NonEmptyArray,
  redaction | RedactionPolicy,
} in

std.deep_seq hil_canary (
  std.deep_seq hil_pipeline (
    {
      schema_version = 1,
      id = "kiln2-aspen-ouroboros",
      objective =
        "Execute OnixResearch/kiln2 Cairn-only Aspen-native self-build Waves 6-10 through Lattice durable DAGs, fleet queues, hash-bound TCB approval gates, and %{hil_pipeline.id} dual-track HIL promotion (Track A %{hil_canary.track_a_chaoscontrol.provenance_class} + Track B %{hil_canary.track_b_physical_hil_canary.provenance_class} >= %{std.string.from_number hil_canary.required_physical_hosts} physical hosts from %{hil_canary.store_prefix}, %{hil_canary.rollback_command}).",
      workflow = hil_pipeline.workflow,
      completion = "await_proposal",
      retry = hil_pipeline.retry,
      budgets = {
        enforced = {
          rounds = true,
          agent_invocations = false,
          tokens = false,
          monetary_microunits = false,
          duration_millis = true,
        },
        limits = {
          rounds = 24,
          agent_invocations = 0,
          tokens = 0,
          monetary_microunits = 0,
          duration_millis = 7200000,
        },
        per_round_upper_bound = {
          rounds = 1,
          agent_invocations = 0,
          tokens = 0,
          monetary_microunits = 0,
          duration_millis = 600000,
        },
      },
      authority = {
        approvers = ["brittonr"],
      },
      triggers = [
        { trigger_id = "schedule-ouroboros", kind = "schedule" },
        { trigger_id = "manual-ouroboros", kind = "manual" },
      ],
      redaction = {
        retain_safe_summaries = true,
      },
    } | OrchestrationDefinition
  )
)
