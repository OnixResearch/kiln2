# Lattice Durable Agent Orchestration Definition for OnixResearch/kiln2 Aspen Ouroboros (Waves 6-8).
#
# Validated and started directly by Lattice (zero interactive shell orchestration):
#   lattice orchestration validate --data-dir ~/.local/share/kiln2/lattice deploy/ouroboros-orchestration.ncl
#   lattice orchestration start    --data-dir ~/.local/share/kiln2/lattice --actor brittonr deploy/ouroboros-orchestration.ncl --output json
let hex_digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"] in
let repeat16 = fun ch =>
  let r4 = ch ++ ch ++ ch ++ ch in
  r4 ++ r4 ++ r4 ++ r4
in
let placeholder_hex_runs = std.array.map repeat16 hex_digits in
let NonPlaceholderHex64 =
  std.contract.custom (fun _label value =>
    if !(std.is_string value) then
      'Error { message = "content_hash must be a 64-character lowercase hex String" }
    else if !(std.string.is_match "^[0-9a-f]{64}$" value) then
      'Error { message = "content_hash must match ^[0-9a-f]{64}$" }
    else if std.array.any (fun run => std.string.contains run value) placeholder_hex_runs then
      'Error { message = "content_hash contains a forbidden synthetic 16-char repeated-hex placeholder run" }
    else
      'Ok value
  )
in
let CircuitBreakerRetries =
  std.contract.from_predicate (fun n => std.is_number n && n >= 0 && n <= 2)
in
let NonEmptyStringArray =
  std.contract.from_predicate (fun arr =>
    std.is_array arr
    && std.array.length arr > 0
    && std.array.all (fun item => std.is_string item && std.string.length item > 0) arr
  )
in
let NonEmptyArray =
  std.contract.from_predicate (fun arr => std.is_array arr && std.array.length arr > 0)
in
let WorkflowRevision = { workflow_name | String, content_hash | NonPlaceholderHex64 } in
let RetryPolicy = { max_observed_failure_retries | CircuitBreakerRetries } in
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
let AuthorityPolicy = { approvers | NonEmptyStringArray } in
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
  triggers | Array TriggerBinding | NonEmptyArray,
  redaction | RedactionPolicy,
} in
{
  schema_version = 1,
  id = "kiln2-aspen-ouroboros",
  objective = "Execute OnixResearch/kiln2 Cairn-only Aspen-native self-build Waves 6-8 through Lattice durable DAGs, fleet queues, and hash-bound TCB approval gates.",
  workflow = {
    workflow_name = "kiln2-cairn-self-build",
    content_hash = "976fae467fe5a3ae5549d07cac05795506cf318c1190c77aa38aa000e64ac566",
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
