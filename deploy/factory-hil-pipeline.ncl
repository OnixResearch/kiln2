# Lattice Durable HIL Canary & ChaosControl Promotion Pipeline Definition for OnixResearch/kiln2
# Wave 10b (`factory-rising-tide-hil-and-chaoscontrol-stage`).
#
# Binds `workflows/cairn-self-build.ncl` (`kiln2-cairn-self-build`) and enforces
# `contracts/ouroboros-contracts.ncl` + `deploy/factory-hil-canary.ncl` at Nickel evaluation time:
# - Track A (`deterministic_chaoscontrol_vm`): live KVM `chaoscontrol-explore` with non-placeholder
#   candidate-identity kernel/initrd BLAKE3 digests (`bugs_found == 0`, zero mock/cassette substitution).
# - Track B (`fresh_physical_host >= 2`): Mantle `/mantle/store` static `x86_64-unknown-linux-musl`
#   canary rollout via `onix deploy` (`nix_invocations_allowed = 0`), live 5-domain
#   `nu scripts/shadow_soak_probe.nu --json` differential parity, and automatic
#   `onix activate --rollback` Merkle generation rollback on any canary fault.
# - Circuit breaker retry bound `max_observed_failure_retries <= 2`, zero hardcoded host paths,
#   zero Python/POSIX shell glue, and mandatory non-empty `non_claims`.
#
# Validated directly by Mantle and Lattice:
#   mantle eval --no-cache deploy/factory-hil-pipeline.ncl
#   lattice -c ~/.local/share/kiln2/lattice/config.ncl orchestration validate deploy/factory-hil-pipeline.ncl
let contracts = import "../contracts/ouroboros-contracts.ncl" in
let hil_canary = import "./factory-hil-canary.ncl" in

let NonEmptyArray =
  std.contract.from_predicate (fun arr => std.is_array arr && std.array.length arr > 0)
in

let StageSpec = {
  stage_id | contracts.NonEmptyCleanString,
  provenance_class | contracts.NonEmptyCleanString,
  substitutable | std.contract.Equal false,
  forbid_mock_or_cassette_replay | contracts.RequireTrue,
  command | contracts.NonEmptyCleanCommand,
  rollback_command | std.contract.Equal "onix activate --rollback",
  nix_invocations_allowed | std.contract.Equal 0,
}
in

let HilPromotionPolicy = {
  schema | std.contract.Equal "kiln2.factory-hil-promotion-policy.v1",
  change_id | contracts.CairnChangeSlug,
  canary_manifest | std.contract.Equal "deploy/factory-hil-canary.ncl",
  store_prefix | std.contract.Equal "/mantle/store",
  binary_target | std.contract.Equal "x86_64-unknown-linux-musl",
  nix_invocations_allowed | std.contract.Equal 0,
  min_distinct_physical_hosts | std.contract.from_predicate (fun n => std.is_number n && (n % 1 == 0) && n >= 2),
  rollback_command | std.contract.Equal "onix activate --rollback",
  retry | contracts.CircuitBreakerRetry,
  stages | Array StageSpec | NonEmptyArray,
  receipt_targets | contracts.NonEmptyCleanStringArray,
  non_claims | contracts.NonEmptyCleanStringArray,
}
in

let hil_policy =
  {
    schema = "kiln2.factory-hil-promotion-policy.v1",
    change_id = hil_canary.change_id,
    canary_manifest = "deploy/factory-hil-canary.ncl",
    store_prefix = hil_canary.store_prefix,
    binary_target = hil_canary.binary_target,
    nix_invocations_allowed = hil_canary.nix_invocations_allowed,
    min_distinct_physical_hosts = hil_canary.required_physical_hosts,
    rollback_command = hil_canary.rollback_command,
    retry = hil_canary.retry,
    stages = [
      {
        stage_id = "track-a-deterministic-chaoscontrol-vm",
        provenance_class = hil_canary.track_a_chaoscontrol.provenance_class,
        substitutable = hil_canary.track_a_chaoscontrol.substitutable_with_track_b,
        forbid_mock_or_cassette_replay = hil_canary.track_a_chaoscontrol.forbid_mock_loopback_or_cassette_replay,
        command = hil_canary.track_a_chaoscontrol.runner,
        rollback_command = hil_canary.merkle_rollback_policy.rollback_command,
        nix_invocations_allowed = hil_canary.nix_invocations_allowed,
      },
      {
        stage_id = "track-b-mantle-multi-host-hil-canary",
        provenance_class = hil_canary.track_b_physical_hil_canary.provenance_class,
        substitutable = hil_canary.track_b_physical_hil_canary.substitutable_with_track_a,
        forbid_mock_or_cassette_replay = hil_canary.track_b_physical_hil_canary.forbid_mock_loopback_or_cassette_replay,
        command = hil_canary.track_b_physical_hil_canary.probe_command,
        rollback_command = hil_canary.merkle_rollback_policy.rollback_command,
        nix_invocations_allowed = hil_canary.nix_invocations_allowed,
      },
      {
        stage_id = "rising-tide-and-cutover-gate-admission",
        provenance_class = hil_canary.track_b_physical_hil_canary.provenance_class,
        substitutable = false,
        forbid_mock_or_cassette_replay = true,
        command = hil_canary.track_b_physical_hil_canary.rising_tide_check_command,
        rollback_command = hil_canary.merkle_rollback_policy.rollback_command,
        nix_invocations_allowed = hil_canary.nix_invocations_allowed,
      },
    ],
    receipt_targets = [
      hil_canary.receipt_targets.hil_canary_receipt,
      hil_canary.receipt_targets.rising_tide_chain,
    ],
    non_claims = hil_canary.non_claims,
  } | HilPromotionPolicy
in

let verified_stage_count = std.array.length hil_policy.stages in
let verified_host_count = std.array.length hil_canary.canary_hosts in
let verified_non_claims_count = std.array.length hil_policy.non_claims in
let verified_receipt_count = std.array.length hil_policy.receipt_targets in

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
  std.deep_seq hil_policy (
    {
      schema_version = 1,
      id = "kiln2-factory-hil-pipeline",
      objective =
        "Promote OnixResearch/kiln2 Cairn candidates through %{std.string.from_number verified_stage_count} non-substitutable dual-track HIL stages: Track A %{hil_canary.track_a_chaoscontrol.provenance_class} (%{hil_canary.track_a_chaoscontrol.runner}) and Track B %{hil_canary.track_b_physical_hil_canary.provenance_class} >= %{std.string.from_number verified_host_count} physical hosts from %{hil_policy.store_prefix} (%{hil_policy.binary_target}, nix=%{std.string.from_number hil_policy.nix_invocations_allowed}) with 5-domain parity and automatic %{hil_policy.rollback_command} (%{std.string.from_number verified_receipt_count} receipts, %{std.string.from_number verified_non_claims_count} non_claims).",
      workflow = {
        workflow_name = "kiln2-cairn-self-build",
        content_hash = "9ee8a0cb8f43d9947df4fef6bb0f99786b61c4c17ae9f340cfa76903e018e90a",
      },
      completion = "await_proposal",
      retry = hil_policy.retry,
      budgets = {
        enforced = {
          rounds = true,
          agent_invocations = false,
          tokens = false,
          monetary_microunits = false,
          duration_millis = true,
        },
        limits = {
          rounds = 12,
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
          duration_millis = 900000,
        },
      },
      authority = {
        approvers = ["brittonr"],
      },
      triggers = [
        { trigger_id = "schedule-factory-hil-canary", kind = "schedule" },
        { trigger_id = "manual-factory-hil-canary", kind = "manual" },
      ],
      redaction = {
        retain_safe_summaries = true,
      },
    } | OrchestrationDefinition
  )
)
