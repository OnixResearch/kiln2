# Pure Nickel Compile/Eval-Time Contracts for OnixResearch/kiln2 Ouroboros & CAS Workflows.
#
# Enforced at Nickel evaluation time (`mantle eval`, `lattice lint`, `lattice pre-commit nickel-check`)
# to reject synthetic placeholder digests, hardcoded host paths, stale archived Cairn slugs,
# forbidden shell glue, unbounded retry loops, and empty authority/trigger arrays before execution.
let prelude = import "../workflows/pre-commit-prelude.ncl" in

let hex_digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"] in
let repeat16 = fun ch =>
  let r4 = ch ++ ch ++ ch ++ ch in
  r4 ++ r4 ++ r4 ++ r4
in
let placeholder_hex_runs = std.array.map repeat16 hex_digits in

let has_placeholder_hex_run = fun s =>
  let lower = std.string.lowercase s in
  std.array.any (fun run => std.string.contains run lower) placeholder_hex_runs
in

let forbidden_host_paths = [
  "/" ++ "home" ++ "/",
  "/" ++ "Users" ++ "/",
] in

let stale_cairn_slugs = [
  std.string.join "-" ["cairn", "autonomous", "ouroboros", "daemon"],
] in

let forbidden_shell_bin_sh = "/" ++ "bin" ++ "/" ++ "sh" in
let forbidden_shell_regex =
  "(^|[^A-Za-z0-9_])(" ++ ("ba" ++ "sh") ++ "|" ++ ("py" ++ "thon3") ++ ")([^A-Za-z0-9_]|$)"
in

let check_clean_text = fun field allow_empty value =>
  if !(std.is_string value) then
    'Error { message = "%{field} must be a String" }
  else if !allow_empty && std.string.length (std.string.trim value) == 0 then
    'Error { message = "%{field} must not be empty" }
  else if has_placeholder_hex_run value then
    'Error { message = "%{field} contains a forbidden synthetic 16-char repeated-hex placeholder digest" }
  else if std.array.any (fun p => std.string.contains p value) forbidden_host_paths then
    'Error { message = "%{field} contains a forbidden hardcoded host path prefix" }
  else if std.array.any (fun slug => std.string.contains slug value) stale_cairn_slugs then
    'Error { message = "%{field} references a stale archived Cairn slug" }
  else if std.string.contains forbidden_shell_bin_sh value || std.string.is_match forbidden_shell_regex value then
    'Error { message = "%{field} invokes forbidden shell-glue executable" }
  else
    'Ok value
in

{
  NonPlaceholderCommand =
    std.contract.custom (fun _label value => check_clean_text "command" true value),

  NonEmptyCleanCommand =
    std.contract.custom (fun _label value => check_clean_text "command" false value),

  NonEmptyCleanString =
    std.contract.custom (fun _label value => check_clean_text "string" false value),

  NonPlaceholderHex64 =
    std.contract.custom (fun _label value =>
      if !(std.is_string value) then
        'Error { message = "digest must be a 64-character lowercase hex String" }
      else if !(std.string.is_match "^[0-9a-f]{64}$" value) then
        'Error { message = "digest must match ^[0-9a-f]{64}$" }
      else if has_placeholder_hex_run value then
        'Error { message = "digest contains a forbidden synthetic 16-char repeated-hex placeholder run" }
      else
        'Ok value
    ),

  CircuitBreakerRetry = {
    max_observed_failure_retries
      | std.contract.from_predicate (fun n => std.is_number n && n >= 0 && n <= 2),
  },

  NonEmptyStringArray =
    std.contract.from_predicate (fun arr =>
      std.is_array arr
      && std.array.length arr > 0
      && std.array.all (fun item => std.is_string item && std.string.length item > 0) arr
    ),

  NonEmptyCleanStringArray =
    std.contract.custom (fun label value =>
      if !(std.is_array value) || std.array.length value == 0 then
        'Error { message = "array must be non-empty" }
      else
        'Ok (std.contract.apply (Array NonEmptyCleanString) label value)
    ),

  CairnChangeSlug =
    std.contract.custom (fun _label value =>
      if !(std.is_string value) || !(std.string.is_match "^[a-z0-9-]+$" value) then
        'Error { message = "change_id must match ^[a-z0-9-]+$" }
      else if std.array.any (fun slug => std.string.contains slug value) stale_cairn_slugs then
        'Error { message = "change_id references a stale archived Cairn slug" }
      else
        'Ok value
    ),

  CairnChannelName =
    std.contract.custom (fun _label value =>
      if !(std.is_string value) || !(std.string.is_match "^ouroboros/cairn-[a-z0-9-]+$" value) then
        'Error { message = "channel must match ^ouroboros/cairn-[a-z0-9-]+$" }
      else
        'Ok value
    ),

  RequireTrue =
    std.contract.custom (fun _label value =>
      if !(std.is_bool value) || !value then
        'Error { message = "required verification gate must pass (true)" }
      else
        'Ok value
    ),

  TcbAttestationRequired =
    std.contract.custom (fun _label value =>
      if !(std.is_string value) || value != "human_with_ban5_negative_deny" then
        'Error { message = "TCB approval attestation must equal \"human_with_ban5_negative_deny\"" }
      else
        'Ok value
    ),

  AutonomousNonTcbGateBundleSchema = {
    change_id | CairnChangeSlug,
    channel | CairnChannelName,
    trusted_verifier_gen | NonPlaceholderHex64,
    candidate_gen | NonPlaceholderHex64,
    cairn_receipt_hash | NonPlaceholderHex64,
    workflow_content_hash | NonPlaceholderHex64,
    nickel_contracts_passed | RequireTrue,
    octet_pure_core_passed | RequireTrue,
    vein_drift_passed | RequireTrue,
    deny_bans_passed | RequireTrue,
    mneme_strict_passed | RequireTrue,
    bao_attestation_passed | RequireTrue,
    required_gates | NonEmptyCleanStringArray,
    orchestration_action | NonEmptyCleanCommand,
    land_command | NonEmptyCleanCommand,
    non_claims | NonEmptyCleanStringArray,
  },

  AutonomousNonTcbGateBundle =
    std.contract.custom (fun label value =>
      let checked = std.contract.apply AutonomousNonTcbGateBundleSchema label value in
      if checked.trusted_verifier_gen == checked.candidate_gen then
        'Error { message = "previous-generation verifier law violated: trusted_verifier_gen == candidate_gen" }
      else if checked.channel != ("ouroboros/cairn-" ++ checked.change_id) then
        'Error { message = "channel must equal ouroboros/cairn-<change_id>" }
      else
        'Ok checked
    ),

  HashBoundTcbApprovalBinding = {
    approval_id | NonEmptyCleanString,
    candidate_gen | NonPlaceholderHex64,
    cairn_receipt_hash | NonPlaceholderHex64,
    tcb_diff_digest | NonPlaceholderHex64,
    workflow_content_hash | NonPlaceholderHex64,
    approval_target_digest | NonPlaceholderHex64,
    tcb_paths | NonEmptyCleanStringArray,
    approvers | NonEmptyCleanStringArray,
    attestation | TcbAttestationRequired,
    approve_command | NonEmptyCleanCommand,
    non_claims | NonEmptyCleanStringArray,
  },

  ReviewInversionDecisionSchema = {
    change_id | CairnChangeSlug,
    channel | CairnChannelName,
    route | std.contract.from_predicate (fun s =>
      s == "autonomous_non_tcb_land" || s == "hash_bound_tcb_approval_gate"
    ),
    human_review_required | Bool,
    candidate_gen | NonPlaceholderHex64,
    cairn_receipt_hash | NonPlaceholderHex64,
    workflow_content_hash | NonPlaceholderHex64,
    orchestration_action | NonEmptyCleanCommand,
    retry | CircuitBreakerRetry,
    non_claims | NonEmptyCleanStringArray,
  },

  ReviewInversionDecision =
    std.contract.custom (fun label value =>
      let checked = std.contract.apply ReviewInversionDecisionSchema label value in
      if checked.channel != ("ouroboros/cairn-" ++ checked.change_id) then
        'Error { message = "channel must equal ouroboros/cairn-<change_id>" }
      else if checked.route == "autonomous_non_tcb_land" && checked.human_review_required then
        'Error { message = "autonomous_non_tcb_land must set human_review_required = false" }
      else if checked.route == "hash_bound_tcb_approval_gate" && !checked.human_review_required then
        'Error { message = "hash_bound_tcb_approval_gate must set human_review_required = true" }
      else
        'Ok checked
    ),

  OuroborosNodeConfig = prelude.NodeConfig & {
    command | NonPlaceholderCommand,
  },

  OuroborosWorkflow = {
    meta | prelude.Meta,
    nodes | Array prelude.Node,
    edges | Array prelude.Edge,
    configs | Array OuroborosNodeConfig,
  },
}
