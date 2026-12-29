# Lattice Durable Agent Orchestration Definition for OnixResearch/kiln2 Aspen Ouroboros (Waves 6-8).
#
# Validated and started directly by Lattice (zero interactive shell orchestration):
#   lattice orchestration validate --data-dir ~/.local/share/kiln2/lattice deploy/ouroboros-orchestration.ncl
#   lattice orchestration start    --data-dir ~/.local/share/kiln2/lattice --actor brittonr deploy/ouroboros-orchestration.ncl --output json
let WorkflowRevision = { workflow_name | String, content_hash | String } in
let RetryPolicy = { max_observed_failure_retries | Number } in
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
let AuthorityPolicy = { approvers | Array String } in
let TriggerBinding = { trigger_id | String, kind | String } in
let RedactionPolicy = { retain_safe_summaries | Bool } in
let OrchestrationDefinition = {
  schema_version | Number,
  id | String,
  objective | String,
  workflow | WorkflowRevision,
  completion | String,
  retry | optional | RetryPolicy,
  budgets | BudgetPolicy,
  authority | AuthorityPolicy,
  triggers | Array TriggerBinding,
  redaction | RedactionPolicy,
} in
{
  schema_version = 1,
  id = "kiln2-aspen-ouroboros",
  objective = "Execute OnixResearch/kiln2 Cairn-only Aspen-native self-build Waves 6-8 through Lattice durable DAGs, fleet queues, and hash-bound TCB approval gates.",
  workflow = {
    workflow_name = "kiln2-cairn-self-build",
    content_hash = "66da369df59ad0adecac08ba6f3efc392ce2428f03086637d542205c744c9d52",
  },
  completion = "await_proposal",
  retry = {
    max_observed_failure_retries = 2,
  },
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
