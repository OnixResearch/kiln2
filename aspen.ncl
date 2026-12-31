# Declarative Aspen (Molten)-native SDLC runtime & Multi-Raft actor profile for OnixResearch/kiln2.
#
# Validated in-process by `lattice pre-commit nickel-check --eval aspen.ncl`.
# Mirrors Aspen's `molten.addressable-actor.profile.v1` survival semantics, Multi-Raft
# partition topology (`crates/kiln-aspen-actors/src/partitions.rs`), `molten mantle-coord`,
# `molten rising-tide`, and zero-SQLite / zero-custom-Raft invariants.
let NonEmptyString =
  std.contract.from_predicate (fun s => std.is_string s && std.string.length s > 0)
in

let SurvivalDisposition = [| 'durable, 'runtime_only, 'unsupported |] in

let SurvivalRule = {
  class | NonEmptyString,
  disposition | SurvivalDisposition,
}
in

let PartitionSpec = {
  name | NonEmptyString,
  group_id | Number,
  raft_engine_profile | std.contract.Equal "dynamic",
  raft_reconfig_barrier_required | std.contract.Equal true,
  owns | Array NonEmptyString,
}
in

let AspenNativeRuntime = {
  schema | std.contract.Equal "molten.kiln2-runtime.v1",
  repo | std.contract.Equal "OnixResearch/kiln2",
  runtime_binary | std.contract.Equal "molten",
  dataspace_encoding | std.contract.Equal "preserves-packed-canonical-v1",
  local_sqlite_forbidden | std.contract.Equal true,
  custom_raft_forbidden | std.contract.Equal true,
  logical_time_only | std.contract.Equal true,
  automatic_external_retry | std.contract.Equal false,
  receipt_grants_authority | std.contract.Equal false,
  inline_payloads_allowed | std.contract.Equal false,
  wasm_policy_wasi_forbidden | std.contract.Equal true,
  required_molten_crates | Array NonEmptyString,
  partitions | Array PartitionSpec,
  survival_matrix | {
    schema | std.contract.Equal "molten.addressable-actor.survival-matrix.v1",
    rules | Array SurvivalRule,
  },
  coord_integrations | {
    mantle_coord_subcommands | Array NonEmptyString,
    rising_tide_subcommands | Array NonEmptyString,
  },
  non_claims | Array NonEmptyString,
}
in

{
  schema = "molten.kiln2-runtime.v1",
  repo = "OnixResearch/kiln2",
  runtime_binary = "molten",
  dataspace_encoding = "preserves-packed-canonical-v1",
  local_sqlite_forbidden = true,
  custom_raft_forbidden = true,
  logical_time_only = true,
  automatic_external_retry = false,
  receipt_grants_authority = false,
  inline_payloads_allowed = false,
  wasm_policy_wasi_forbidden = true,
  required_molten_crates = [
    "aspen-sdk",
    "molten-core",
    "molten-preserves-core",
    "molten-dataspace-core",
    "molten-evidence-proof-core",
    "molten-raft-core",
    "molten-raft-runtime",
    "molten-capability-authority-core",
    "molten-wasm-policy-core",
  ],
  partitions = [
    {
      name = "claims",
      group_id = 1,
      raft_engine_profile = "dynamic",
      raft_reconfig_barrier_required = true,
      owns = ["kiln2.aspen.claim-lease.v1", "kiln2.aspen.claim-released.v1"],
    },
    {
      name = "host-drains",
      group_id = 2,
      raft_engine_profile = "dynamic",
      raft_reconfig_barrier_required = true,
      owns = ["kiln2.aspen.host-drain.v1"],
    },
    {
      name = "merge-train",
      group_id = 3,
      raft_engine_profile = "dynamic",
      raft_reconfig_barrier_required = true,
      owns = ["kiln2.aspen.merge-verdict.v1"],
    },
    {
      name = "cairn-changes",
      group_id = 4,
      raft_engine_profile = "dynamic",
      raft_reconfig_barrier_required = true,
      owns = ["kiln2.aspen.cairn-change.v1"],
    },
  ],
  survival_matrix = {
    schema = "molten.addressable-actor.survival-matrix.v1",
    rules = [
      { class = "durable-state", disposition = 'durable },
      { class = "mailbox-entries", disposition = 'durable },
      { class = "completed-semantic-events", disposition = 'durable },
      { class = "checkpoints", disposition = 'durable },
      { class = "processes", disposition = 'runtime_only },
      { class = "streams", disposition = 'runtime_only },
      { class = "sessions", disposition = 'runtime_only },
      { class = "partial-callbacks", disposition = 'unsupported },
      { class = "in-flight-deltas", disposition = 'unsupported },
    ],
  },
  coord_integrations = {
    mantle_coord_subcommands = ["lease-pin", "gc-plan-check", "replay-record", "replay-list"],
    rising_tide_subcommands = ["emit", "matrix", "promote-check"],
  },
  non_claims = [
    "actor-identity-does-not-grant-authority",
    "wake-success-does-not-prove-transport-delivery",
    "checkpoint-possession-does-not-prove-survival",
    "runtime-processes-streams-sessions-callbacks-and-deltas-do-not-survive",
    "unknown-external-effects-are-not-retried-automatically",
    "actor-receipts-do-not-authorize-mutation-activation-release-or-retry",
  ],
} | AspenNativeRuntime
