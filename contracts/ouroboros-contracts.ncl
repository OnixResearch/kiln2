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

{
  NonPlaceholderCommand =
    std.contract.custom (fun _label value =>
      if !(std.is_string value) then
        'Error { message = "command must be a String" }
      else if has_placeholder_hex_run value then
        'Error { message = "command contains a forbidden synthetic 16-char repeated-hex placeholder digest" }
      else if std.array.any (fun p => std.string.contains p value) forbidden_host_paths then
        'Error { message = "command contains a forbidden hardcoded host path prefix" }
      else if std.array.any (fun slug => std.string.contains slug value) stale_cairn_slugs then
        'Error { message = "command references a stale archived Cairn slug" }
      else if std.string.contains forbidden_shell_bin_sh value || std.string.is_match forbidden_shell_regex value then
        'Error { message = "command invokes forbidden shell-glue executable" }
      else
        'Ok value
    ),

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
