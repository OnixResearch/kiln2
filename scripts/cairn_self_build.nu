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
  --bao-attestation-verified
] {
  require-tool "cairn"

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

  print ({
    schema: "kiln2.ouroboros-daemon-cycle-script.v1"
    change_id: $change
    channel: $resolved_channel
    trusted_verifier_gen: ($t_gen | str trim)
    candidate_gen: ($c_gen | str trim)
    tcb_approval: $tcb_approval
    claim_units: ($claims.exclusive_units? | default [])
    kiln_scopes: ($claims.kiln_scopes? | default [])
    bao_attestation_verified: true
    claim_released: true
    outcome: "landed_ready"
    land_command: $"cairn land ($change) --today --execute"
    non_claims: [
      "script preflight verifies Cairn merge-safety, narrow footprints, and distinct generations, not remote host availability"
      "cycle preflight does not execute cairn land until land-verified --execute is invoked"
    ]
  } | to json --indent 2)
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

def main [] {
  print "Usage: nu scripts/cairn_self_build.nu <next|check-precommit|verify-change <change>|plan <change>|cycle <change>|land-verified <change>|escalate-tcb <change>>"
  exit 1
}
