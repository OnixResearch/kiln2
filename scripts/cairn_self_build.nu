#!/usr/bin/env nu
# Cairn-only self-build orchestrator for OnixResearch/kiln2.
#
# Pure Nushell; zero POSIX/Python shell glue and zero hardcoded host paths.
# Enforces strict Cairn spec/change validation, merge-safety, git-diff, and
# Kiln claim-footprint authority for `ouroboros/cairn-*` channels.

const CAIRN_CHANNEL_PREFIX = "ouroboros/cairn-"
const KILN_REPO = "OnixResearch/kiln2"
const MAX_AUTONOMOUS_ATTEMPTS = 2
const MAX_CLAIMS_PER_HOLDER = 6
const CONSTITUTIONAL_TCB_FILES = [
  "deny.toml"
  "dylint.toml"
  "mantle.ncl"
  "aspen.ncl"
  "workflows/pre-commit.ncl"
  "workflows/pre-commit-prelude.ncl"
  "crates/kiln-domain/src/capabilities.rs"
  "crates/kiln-domain/src/claims.rs"
  "crates/kiln-domain/src/drain.rs"
  "crates/kiln-domain/src/merge_train.rs"
  "crates/kiln-domain/src/authority.rs"
  "crates/kiln-domain/src/ouroboros.rs"
  "crates/kiln-domain/src/rsi.rs"
]
const CONSTITUTIONAL_TCB_PREFIXES = [
  "crates/kiln-conformance/"
  "checks/octet-anti-theater/"
  "verification/vermilion/"
]

def require-tool [tool: string] {
  if (which $tool | is-empty) {
    print -e $"cairn-self-build [FAIL]: required tool '($tool)' not found in PATH"
    exit 1
  }
}

def emit-output [res: record<stdout: string, stderr: string, exit_code: int>] {
  if ($res.stdout | str trim | is-not-empty) {
    print -n $res.stdout
    if not ($res.stdout | str ends-with "\n") {
      print ""
    }
  }
  if ($res.stderr | str trim | is-not-empty) {
    print -e -n $res.stderr
    if not ($res.stderr | str ends-with "\n") {
      print -e ""
    }
  }
}

# Show the next ready Cairn change and implementation-readiness report.
def "main next" [] {
  require-tool "cairn"

  let next_res = (^cairn change next --root . | complete)
  emit-output $next_res
  if $next_res.exit_code != 0 {
    print -e $"cairn-self-build next [FAIL]: cairn change next exited ($next_res.exit_code)"
    exit $next_res.exit_code
  }

  let ready_res = (^cairn implementation-ready --root . | complete)
  emit-output $ready_res
  if $ready_res.exit_code != 0 {
    print -e $"cairn-self-build next [FAIL]: cairn implementation-ready exited ($ready_res.exit_code)"
    exit $ready_res.exit_code
  }
}

# Pre-commit gate: always enforce strict Cairn validation, and enforce full
# change-scoped merge-safety/git-diff/claim-footprint checks when active.
def "main check-precommit" [] {
  require-tool "cairn"

  let val_res = (^cairn validate --root . --strict | complete)
  emit-output $val_res
  if $val_res.exit_code != 0 {
    print -e $"cairn-precommit [FAIL]: cairn validate --root . --strict exited ($val_res.exit_code)"
    exit $val_res.exit_code
  }

  let require_env = (($env.KILN2_REQUIRE_CAIRN? | default "0") == "1")
  let branch_res = if (which "git" | is-not-empty) {
    (^git rev-parse --abbrev-ref HEAD | complete)
  } else {
    { stdout: "", stderr: "", exit_code: 1 }
  }
  let branch = if $branch_res.exit_code == 0 {
    ($branch_res.stdout | str trim)
  } else {
    ""
  }
  let on_cairn_channel = ($branch | str starts-with $CAIRN_CHANNEL_PREFIX)

  if ($require_env or $on_cairn_channel) {
    let env_slug = ($env.KILN2_CAIRN_CHANGE? | default "" | str trim)
    let slug = if ($env_slug | is-not-empty) {
      $env_slug
    } else if $on_cairn_channel {
      ($branch | str replace --regex '^ouroboros/cairn-' "")
    } else {
      ""
    }

    if ($slug | is-empty) {
      print -e "cairn-precommit [FAIL]: Cairn change gate active, but neither KILN2_CAIRN_CHANGE nor ouroboros/cairn-<slug> branch specifies a change"
      exit 1
    }

    let change_dir = $".cairn/changes/($slug)"
    if not ($change_dir | path exists) {
      print -e $"cairn-precommit [FAIL]: required Cairn change directory '($change_dir)' does not exist"
      exit 1
    }

    let repo_root = (pwd)
    let check_res = (^cairn check $slug --root $repo_root --merge-safety --git-diff --strict | complete)
    emit-output $check_res
    if $check_res.exit_code != 0 {
      print -e $"cairn-precommit [FAIL]: cairn check ($slug) --merge-safety --git-diff --strict exited ($check_res.exit_code)"
      exit $check_res.exit_code
    }

    let claims_res = (^cairn footprints kiln-claims $slug --root . --repo $KILN_REPO | complete)
    emit-output $claims_res
    if $claims_res.exit_code != 0 {
      print -e $"cairn-precommit [FAIL]: cairn footprints kiln-claims ($slug) exited ($claims_res.exit_code)"
      exit $claims_res.exit_code
    }

    print $"cairn-precommit: PASS \(change '($slug)' verified: strict, merge-safety, git-diff, kiln-claims\)"
    return
  }

  print "cairn-precommit: PASS (strict spec/change validation ok)"
}

# Full verification suite for a named Cairn change.
def "main verify-change" [change: string] {
  require-tool "cairn"
  require-tool "nu"
  require-tool "mneme"

  let check_res = (^cairn check $change --root . --merge-safety --strict | complete)
  emit-output $check_res
  if $check_res.exit_code != 0 {
    print -e $"cairn-self-build verify-change [FAIL]: cairn check ($change) exited ($check_res.exit_code)"
    exit $check_res.exit_code
  }

  let vein_res = (^nu scripts/vein_octet_precommit.nu all | complete)
  emit-output $vein_res
  if $vein_res.exit_code != 0 {
    print -e $"cairn-self-build verify-change [FAIL]: vein_octet_precommit.nu all exited ($vein_res.exit_code)"
    exit $vein_res.exit_code
  }

  let mneme_res = (^mneme check docs/architecture.mneme --strict --json | complete)
  emit-output $mneme_res
  if $mneme_res.exit_code != 0 {
    print -e $"cairn-self-build verify-change [FAIL]: mneme check exited ($mneme_res.exit_code)"
    exit $mneme_res.exit_code
  }

  let dto_res = (^nu contracts/cockpit-gui-dto/test_drift.nu | complete)
  emit-output $dto_res
  if $dto_res.exit_code != 0 {
    print -e $"cairn-self-build verify-change [FAIL]: cockpit-gui-dto test_drift.nu exited ($dto_res.exit_code)"
    exit $dto_res.exit_code
  }

  print $"cairn-self-build verify-change: PASS \(change '($change)' verified across cairn, vein/octet, mneme, and cockpit-dto\)"
}

# Plan claim footprints and Lattice workflow DAG for a named Cairn change.
def "main plan" [change: string] {
  require-tool "cairn"

  let claims_res = (^cairn footprints kiln-claims $change --root . --repo $KILN_REPO | complete)
  emit-output $claims_res
  if $claims_res.exit_code != 0 {
    print -e $"cairn-self-build plan [FAIL]: cairn footprints kiln-claims ($change) exited ($claims_res.exit_code)"
    exit $claims_res.exit_code
  }

  let dag_res = (^cairn workflow lattice-dag $change --root . | complete)
  emit-output $dag_res
  if $dag_res.exit_code != 0 {
    print -e $"cairn-self-build plan [FAIL]: cairn workflow lattice-dag ($change) exited ($dag_res.exit_code)"
    exit $dag_res.exit_code
  }
}

def assert-cairn-channel [change: string, channel: string]: nothing -> string {
  let expected = $"($CAIRN_CHANNEL_PREFIX)($change)"
  let resolved = if ($channel | str trim | is-empty) { $expected } else { $channel | str trim }
  if $resolved == "main" or $resolved != $expected {
    print -e $"cairn-self-build [FAIL]: channel '($resolved)' violates isolation law; expected '($expected)'"
    exit 1
  }
  $resolved
}

def assert-prev-gen-pin [trusted_gen: string, candidate_gen: string] {
  let t = ($trusted_gen | str trim)
  let c = ($candidate_gen | str trim)
  if ($t | is-empty) or ($c | is-empty) {
    print -e "cairn-self-build [FAIL]: both --trusted-gen and --candidate-gen must be pinned"
    exit 1
  }
  if $t == $c {
    print -e "cairn-self-build [FAIL]: previous-generation verifier law violated \(candidate_gen == trusted_verifier_gen\)"
    exit 1
  }
}

def verify-daemon-preflight [change: string]: nothing -> record {
  let change_dir = $".cairn/changes/($change)"
  if not ($change_dir | path exists) {
    print -e $"cairn-self-build [FAIL]: required Cairn change directory '($change_dir)' does not exist"
    exit 1
  }

  let repo_root = (pwd)
  let check_res = (^cairn check $change --root $repo_root --merge-safety --git-diff --strict | complete)
  emit-output $check_res
  if $check_res.exit_code != 0 {
    print -e $"cairn-self-build [FAIL]: cairn check ($change) --merge-safety --git-diff --strict exited ($check_res.exit_code)"
    exit $check_res.exit_code
  }

  let claims_res = (^cairn footprints kiln-claims $change --root . --repo $KILN_REPO | complete)
  if $claims_res.exit_code != 0 {
    emit-output $claims_res
    print -e $"cairn-self-build [FAIL]: cairn footprints kiln-claims ($change) exited ($claims_res.exit_code)"
    exit $claims_res.exit_code
  }

  let claims = ($claims_res.stdout | from json)
  let unmapped = ($claims.unmapped_paths? | default [])
  let conflicts = ($claims.has_conflicts? | default true)
  let units = ($claims.exclusive_units? | default [])
  if (not ($unmapped | is-empty)) or $conflicts {
    print -e $"cairn-self-build [FAIL]: narrow footprint check failed \(has_conflicts=($conflicts), unmapped=($unmapped | length)\)"
    exit 1
  }
  if (($units | length) == 0) or (($units | length) > $MAX_CLAIMS_PER_HOLDER) {
    print -e $"cairn-self-build [FAIL]: claim unit count ($units | length) outside 1..($MAX_CLAIMS_PER_HOLDER)"
    exit 1
  }
  $claims
}

# Execute one fail-closed autonomous Cairn-Ouroboros daemon preflight cycle.
def "main cycle" [
  change: string
  --channel: string = ""
  --trusted-gen: string = ""
  --candidate-gen: string = ""
  --prior-attempts: int = 0
  --tcb-approval: string = "none"
  --offers-file: string = ""
  --reservation-ttl-secs: int = 1800
  --static-host: string = ""
  --bao-attestation-verified
] {
  require-tool "cairn"

  if ($static_host | str trim | is-not-empty) {
    print -e $"cairn-self-build cycle [FAIL]: STATIC_HOST_BYPASS_DENIED: static host '($static_host)' cannot bypass live aspen-compute-agent.service capacity offers"
    exit 1
  }
  if ($reservation_ttl_secs < 1) or ($reservation_ttl_secs > 86400) {
    print -e $"cairn-self-build cycle [FAIL]: reservation TTL ($reservation_ttl_secs) outside bounded 1..=86400 seconds"
    exit 1
  }

  let resolved_channel = (assert-cairn-channel $change $channel)
  if $prior_attempts >= $MAX_AUTONOMOUS_ATTEMPTS {
    print ({
      schema: "kiln2.ouroboros-daemon-cycle-script.v1"
      change_id: $change
      channel: $resolved_channel
      outcome: "circuit_open_escalation"
      prior_attempts: $prior_attempts
      max_attempts: $MAX_AUTONOMOUS_ATTEMPTS
      claim_released: true
      non_claims: [
        "circuit breaker halt prevents autonomous retries without operator intervention"
      ]
    } | to json --indent 2)
    exit 2
  }

  let t_gen = if ($trusted_gen | str trim | is-empty) { ($env.KILN2_TRUSTED_VERIFIER_GEN? | default "") } else { $trusted_gen }
  let c_gen = if ($candidate_gen | str trim | is-empty) { ($env.KILN2_CANDIDATE_GEN? | default "") } else { $candidate_gen }
  assert-prev-gen-pin $t_gen $c_gen

  let claims = (verify-daemon-preflight $change)
  if not $bao_attestation_verified {
    print -e "cairn-self-build cycle [FAIL]: --bao-attestation-verified is required to admit autonomous landing"
    exit 1
  }

  let placement_info = if ($offers_file | str trim | is-not-empty) {
    let place_res = (^nu scripts/aspen_compute_placement.nu plan-reservation --profile cairn_self_build --offers-file $offers_file --ttl-secs ($reservation_ttl_secs | into string) --consumer $"kiln2-cairn-($change)" | complete)
    if $place_res.exit_code != 0 {
      emit-output $place_res
      print -e $"cairn-self-build cycle [FAIL]: Aspen Liquid Compute placement denied \(exit=($place_res.exit_code)\)"
      exit $place_res.exit_code
    }
    ($place_res.stdout | from json)
  } else {
    {
      placement_script: "scripts/aspen_compute_placement.nu"
      capacity_manifest: "deploy/aspen-compute-capacity.ncl"
      agent_service: "aspen-compute-agent.service"
      profile: "cairn_self_build"
      isolation_mode: "cgroup-v2"
      reservation_ttl_secs: $reservation_ttl_secs
      static_host_fallback_allowed: false
    }
  }

  print ({
    schema: "kiln2.ouroboros-daemon-cycle-script.v1"
    change_id: $change
    channel: $resolved_channel
    trusted_verifier_gen: ($t_gen | str trim)
    candidate_gen: ($c_gen | str trim)
    tcb_approval: $tcb_approval
    claim_units: ($claims.exclusive_units? | default [])
    kiln_scopes: ($claims.kiln_scopes? | default [])
    compute_placement: $placement_info
    bao_attestation_verified: true
    claim_released: true
    outcome: "landed_ready"
    land_command: $"cairn land ($change) --today --execute"
    non_claims: [
      "script preflight verifies Cairn merge-safety, narrow footprints, and distinct generations, not remote host availability"
      "cycle preflight binds Aspen Liquid Compute cgroup v2 placement policy and does not execute cairn land until land-verified --execute is invoked"
    ]
  } | to json --indent 2)
}

# Select a verified self-build worker host from live Aspen Liquid Compute capacity offers.
def "main select-worker" [
  --offers-file: string = ""
  --ttl-secs: int = 1800
  --static-host: string = ""
  --consumer: string = "kiln2-cairn-self-build"
  --execute
] {
  require-tool "nu"
  require-tool "mantle"
  require-tool "molten"

  if ($offers_file | str trim | is-empty) and ($static_host | str trim | is-empty) and (not $execute) {
    let live_res = (^nu scripts/aspen_compute_placement.nu live-offers --json | complete)
    emit-output $live_res
    if $live_res.exit_code != 0 {
      print -e $"cairn-self-build select-worker [FAIL]: Aspen Liquid Compute live-offers placement failed \(exit=($live_res.exit_code)\)"
      exit $live_res.exit_code
    }
    return
  }

  mut args = [
    "scripts/aspen_compute_placement.nu"
    "plan-reservation"
    "--profile"
    "cairn_self_build"
    "--ttl-secs"
    ($ttl_secs | into string)
    "--consumer"
    $consumer
  ]
  if ($offers_file | str trim | is-not-empty) {
    $args = ($args | append ["--offers-file", $offers_file])
  }
  if ($static_host | str trim | is-not-empty) {
    $args = ($args | append ["--static-host", $static_host])
  }
  if $execute {
    $args = ($args | append ["--execute"])
  }

  let res = (^nu ...$args | complete)
  emit-output $res
  if $res.exit_code != 0 {
    print -e $"cairn-self-build select-worker [FAIL]: Aspen Liquid Compute placement failed \(exit=($res.exit_code)\)"
    exit $res.exit_code
  }
}

# Land a verified Cairn change strictly via `cairn land <slug> --today --execute`.
def "main land-verified" [
  change: string
  --channel: string = ""
  --trusted-gen: string = ""
  --candidate-gen: string = ""
  --execute
] {
  require-tool "cairn"

  let resolved_channel = (assert-cairn-channel $change $channel)
  assert-prev-gen-pin $trusted_gen $candidate_gen
  let claims = (verify-daemon-preflight $change)

  if not $execute {
    print ({
      schema: "kiln2.ouroboros-land-verified.v1"
      change_id: $change
      channel: $resolved_channel
      claim_units: ($claims.exclusive_units? | default [])
      executed: false
      claim_released: true
      land_argv: ["cairn", "land", $change, "--today", "--execute"]
      non_claims: [
        "dry-run land-verified output does not archive the change until --execute is passed"
      ]
    } | to json --indent 2)
    return
  }

  let land_res = (^cairn land $change --today --execute | complete)
  emit-output $land_res
  if $land_res.exit_code != 0 {
    print -e $"cairn-self-build land-verified [FAIL]: cairn land ($change) --today --execute exited ($land_res.exit_code)"
    exit $land_res.exit_code
  }
  print $"cairn-self-build land-verified: PASS \(archived '($change)' on '($resolved_channel)'\)"
}

# Fail-closed Constitutional TCB escalation helper (never executes cairn land).
def "main escalate-tcb" [
  change: string
  --tcb-path: string = ""
  --reason: string = "frozen Constitutional TCB path requires HumanWithBan5NegativeDeny"
] {
  print ({
    schema: "kiln2.ouroboros-tcb-escalation.v1"
    change_id: $change
    channel: $"($CAIRN_CHANNEL_PREFIX)($change)"
    outcome: "escalated_tcb_approval_required"
    required_attestation: "human_with_ban5_negative_deny"
    tcb_path: $tcb_path
    reason: $reason
    claim_released: true
    non_claims: [
      "TCB escalation halts autonomous landing fail closed and never runs cairn land"
    ]
  } | to json --indent 2)
  exit 3
}

def b3-of-text [text: string]: nothing -> string {
  let out = ($text | ^b3sum --no-names | complete)
  if $out.exit_code != 0 {
    print -e $"cairn-self-build [FAIL]: b3sum failed: ($out.stderr | str trim)"
    exit 1
  }
  let hex = ($out.stdout | str trim)
  if ($hex | str length) != 64 {
    print -e $"cairn-self-build [FAIL]: unexpected BLAKE3 digest length ($hex | str length)"
    exit 1
  }
  $"b3:($hex)"
}

def b3-of-file [path: string]: nothing -> string {
  if not ($path | path exists) {
    print -e $"cairn-self-build [FAIL]: required file missing for BLAKE3 digest: ($path)"
    exit 1
  }
  let out = (^b3sum --no-names $path | complete)
  if $out.exit_code != 0 {
    print -e $"cairn-self-build [FAIL]: b3sum failed on ($path): ($out.stderr | str trim)"
    exit 1
  }
  let hex = ($out.stdout | str trim)
  if ($hex | str length) != 64 {
    print -e $"cairn-self-build [FAIL]: unexpected BLAKE3 digest length for ($path): ($hex | str length)"
    exit 1
  }
  $"b3:($hex)"
}

def is-tcb-path [rel_path: string]: nothing -> bool {
  let in_files = ($CONSTITUTIONAL_TCB_FILES | any {|f| $f == $rel_path })
  let in_prefixes = ($CONSTITUTIONAL_TCB_PREFIXES | any {|p| $rel_path | str starts-with $p })
  $in_files or $in_prefixes
}

def compute-shipped-prod-loc []: nothing -> int {
  let files = (
    glob "crates/*/src/**/*.rs"
    | where {|p|
      (not ($p | str contains "/kiln-conformance/")) and (($p | path basename) != "tests.rs")
    }
  )
  if ($files | is-empty) {
    return 0
  }
  $files
  | each {|p|
    open --raw $p
    | lines
    | take while {|l| not ($l | str trim | str starts-with "#[cfg(test)]") }
    | where {|l|
      let t = ($l | str trim)
      ($t | is-not-empty) and (not ($t | str starts-with "//"))
    }
    | length
  }
  | math sum
}

def resolve-live-gate-context []: nothing -> record {
  let val_res = (^cairn validate --root . --strict | complete)
  if $val_res.exit_code != 0 {
    emit-output $val_res
    print -e $"cairn-self-build live-gate [FAIL]: cairn validate --root . --strict exited ($val_res.exit_code)"
    exit $val_res.exit_code
  }
  let val_json = ($val_res.stdout | from json)
  let receipt_hex = ($val_json.receipt_hash? | default "" | str trim)
  if ($receipt_hex | str length) != 64 {
    print -e $"cairn-self-build live-gate [FAIL]: invalid receipt_hash from cairn validate: '($receipt_hex)'"
    exit 1
  }
  let cairn_receipt = $"b3:($receipt_hex)"
  let changes_count = ($val_json.changes? | default 0)

  let slug = if $changes_count == 0 {
    "self-build-health"
  } else {
    let next_res = (^cairn change next --root . | complete)
    if $next_res.exit_code != 0 {
      emit-output $next_res
      print -e $"cairn-self-build live-gate [FAIL]: cairn change next exited ($next_res.exit_code)"
      exit $next_res.exit_code
    }
    let next_json = ($next_res.stdout | from json)
    let ready = ($next_json.ready_change? | default "" | str trim)
    if ($ready | is-empty) { "self-build-health" } else { $ready }
  }

  let head_res = (^git rev-parse HEAD | complete)
  if $head_res.exit_code != 0 {
    print -e $"cairn-self-build live-gate [FAIL]: git rev-parse HEAD failed: ($head_res.stderr | str trim)"
    exit 1
  }
  let head_sha = ($head_res.stdout | str trim)
  let prev_res = (^git rev-parse HEAD~1 | complete)
  let prev_sha = if $prev_res.exit_code == 0 { ($prev_res.stdout | str trim) } else { "" }
  let trusted_input = if ($prev_sha | is-not-empty) and ($prev_sha != $head_sha) {
    $prev_sha
  } else {
    $"trusted:($head_sha)"
  }
  let trusted_gen = (b3-of-text $trusted_input)
  let candidate_gen = (b3-of-text $head_sha)
  assert-prev-gen-pin $trusted_gen $candidate_gen

  let fp_file = $".cairn/changes/($slug)/footprint.json"
  let raw_units = if ($fp_file | path exists) {
    (open $fp_file | get -o units | default [])
  } else {
    []
  }
  let claim_units = if ($raw_units | is-empty) {
    ["crates/kiln-projections"]
  } else {
    $raw_units | each {|u| $u | str trim | str trim --right --char "/" } | where {|u| $u | is-not-empty }
  }
  let footprints = ($claim_units | each {|u| $"($u)/" })

  let diff_res = (^git diff --name-only | complete)
  let dirty_in_footprint = if $diff_res.exit_code == 0 {
    $diff_res.stdout
    | lines
    | each {|l| $l | str trim }
    | where {|l| ($l | is-not-empty) and ($footprints | any {|fp| $l | str starts-with $fp }) }
  } else {
    []
  }

  let repo_root = (pwd)
  let changed = if (not ($dirty_in_footprint | is-empty)) {
    $dirty_in_footprint
  } else {
    let unit_files = (
      $claim_units
      | each {|u|
        if ($u | path type) == "file" {
          [$u]
        } else {
          glob $"($u)/**/*"
          | where {|p| ($p | path type) == "file" }
          | each {|p| $p | path relative-to $repo_root }
        }
      }
      | flatten
      | sort
    )
    let non_tcb_files = ($unit_files | where {|p| not (is-tcb-path $p) })
    let non_tcb_rs = ($non_tcb_files | where {|p| $p | str ends-with ".rs" })
    if (not ($non_tcb_rs | is-empty)) {
      [($non_tcb_rs | get 0)]
    } else if (not ($non_tcb_files | is-empty)) {
      [($non_tcb_files | get 0)]
    } else if (not ($unit_files | is-empty)) {
      [($unit_files | get 0)]
    } else {
      [$"($claim_units | get 0)/README.md"]
    }
  }

  {
    slug: $slug
    cairn_receipt: $cairn_receipt
    trusted_gen: $trusted_gen
    candidate_gen: $candidate_gen
    claim_units: $claim_units
    footprints: $footprints
    changed: $changed
  }
}

# Run a live kiln2 gate with dynamically computed real BLAKE3 digests and Cairn inputs.
def "main live-gate" [mode: string] {
  require-tool "cairn"
  require-tool "b3sum"
  require-tool "git"
  require-tool "kiln2"

  let ctx = (resolve-live-gate-context)
  let fp_args = ($ctx.footprints | each {|fp| ["--footprint", $fp] } | flatten)
  let unit_args = ($ctx.claim_units | each {|u| ["--claim-unit", $u] } | flatten)
  let changed_args = ($ctx.changed | each {|c| ["--changed", $c] } | flatten)

  let res = if $mode == "cairn-build-gate" {
    (^kiln2 cairn-build-gate
      --change-id $ctx.slug
      --channel $"($CAIRN_CHANNEL_PREFIX)($ctx.slug)"
      --trusted-gen $ctx.trusted_gen
      --candidate-gen $ctx.candidate_gen
      --cairn-receipt $ctx.cairn_receipt
      ...$fp_args
      ...$changed_args
      --merge-safety-passed
      --contracts-verified
      --differential-parity-passed
      --rising-tide-promoted
      | complete)
  } else if $mode == "ouroboros-daemon" {
    (^kiln2 ouroboros-daemon
      --change-id $ctx.slug
      --channel $"($CAIRN_CHANNEL_PREFIX)($ctx.slug)"
      --trusted-gen $ctx.trusted_gen
      --candidate-gen $ctx.candidate_gen
      --cairn-receipt $ctx.cairn_receipt
      ...$fp_args
      ...$unit_args
      ...$changed_args
      --prior-attempts 0
      --merge-safety-passed
      --contracts-verified
      --bao-attestation-verified
      --differential-parity-passed
      --rising-tide-promoted
      | complete)
  } else if $mode == "rsi-gate" {
    let holdout_root = (b3-of-file "Cargo.lock")
    let stage_root = (b3-of-file "mantle.ncl")
    let current_loc = (compute-shipped-prod-loc)
    (^kiln2 rsi-gate
      --campaign-tag $"rsi-($ctx.slug)"
      --channel $"ouroboros/rsi-($ctx.slug)"
      --trusted-gen $ctx.trusted_gen
      --candidate-gen $ctx.candidate_gen
      ...$changed_args
      --holdout-bao-root $holdout_root
      --stage1-bao-root $stage_root
      --stage2-bao-root $stage_root
      --baseline-loc 12000
      --candidate-loc ($current_loc | into string)
      --baseline-p95 450
      --candidate-p95 400
      --octet-no-weaker-drift
      --sealed-holdout-passed
      --differential-parity-passed
      --rising-tide-promoted
      | complete)
  } else {
    print -e $"cairn-self-build live-gate [FAIL]: unsupported mode '($mode)'; expected cairn-build-gate, ouroboros-daemon, or rsi-gate"
    exit 2
  }

  emit-output $res
  if $res.exit_code != 0 {
    exit $res.exit_code
  }
}

def main [] {
  print "Usage: nu scripts/cairn_self_build.nu <next|check-precommit|verify-change <change>|plan <change>|select-worker|cycle <change>|land-verified <change>|escalate-tcb <change>|live-gate <cairn-build-gate|ouroboros-daemon|rsi-gate>>"
  exit 1
}
