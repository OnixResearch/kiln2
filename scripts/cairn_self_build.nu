#!/usr/bin/env nu
# Cairn-only self-build orchestrator for OnixResearch/kiln2.
#
# Pure Nushell; zero POSIX/Python shell glue and zero hardcoded host paths.
# Enforces strict Cairn spec/change validation, merge-safety, git-diff, and
# Kiln claim-footprint authority for `ouroboros/cairn-*` channels.

const CAIRN_CHANNEL_PREFIX = "ouroboros/cairn-"
const KILN_REPO = "OnixResearch/kiln2"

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

def main [] {
  print "Usage: nu scripts/cairn_self_build.nu <next|check-precommit|verify-change <change>|plan <change>>"
  exit 1
}
