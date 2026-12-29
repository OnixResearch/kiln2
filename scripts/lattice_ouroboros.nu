#!/usr/bin/env nu
# Pure-Nushell thin CLI wrapper for Lattice-owned Ouroboros work execution in OnixResearch/kiln2.
#
# Lattice (not an interactive shell) owns durable workflow runs, Redb state, capability-tagged
# fleet task queues, durable approvals, orchestration rounds, and scheduler evaluation.
# Zero Nix, zero POSIX/bash, zero hardcoded host paths.

const QUEUE_NAME = "kiln2-aspen-ouroboros"
const SELF_BUILD_WORKFLOW = "kiln2-cairn-self-build"
const ORCHESTRATION_DEF = "deploy/ouroboros-orchestration.ncl"
const TCB_PREFIXES = ["crates/kiln-conformance", "crates/kiln-domain", "checks/octet-anti-theater", "verification/vermilion"]

def resolve-data-dir [override: string]: nothing -> string {
  let trimmed = ($override | str trim)
  if not ($trimmed | is-empty) {
    return $trimmed
  }
  let env_dir = ($env.KILN2_LATTICE_DATA_DIR? | default "" | str trim)
  if not ($env_dir | is-empty) {
    return $env_dir
  }
  let home = ($env.HOME? | default "" | str trim)
  if ($home | is-empty) {
    error make { msg: "HOME is unset and neither --data-dir nor KILN2_LATTICE_DATA_DIR was provided" }
  }
  $home | path join ".local" "share" "kiln2" "lattice"
}

# Import all Ouroboros & Cairn Lattice workflows into the persistent Lattice Redb store.
def "main sync" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let workflows = [
    "workflows/cairn-self-build.ncl"
    "workflows/ouroboros-bootstrap.ncl"
    "workflows/ouroboros-self-heal.ncl"
    "workflows/ouroboros-rollout.ncl"
    "workflows/rsi-campaign.ncl"
    "workflows/mantle-cas-bao.ncl"
  ]
  for wf in $workflows {
    let res = (^lattice import --data-dir $dir $wf | complete)
    if $res.exit_code != 0 {
      error make { msg: $"lattice import failed for ($wf): ($res.stderr | str trim)" }
    }
    print ($res.stdout | str trim)
  }
  let val = (^lattice orchestration validate --data-dir $dir $ORCHESTRATION_DEF | complete)
  if $val.exit_code != 0 {
    error make { msg: $"lattice orchestration validate failed: ($val.stderr | str trim) ($val.stdout | str trim)" }
  }
  print ($val.stdout | str trim)
}

# Enqueue all currently implementation-ready Cairns from `cairn implementation-ready` into
# Lattice's durable capability-tagged fleet task queue (`kiln2-aspen-ouroboros`).
def "main enqueue-ready" [--data-dir: string = "", --run-id: int = 0] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let ready_out = (^cairn implementation-ready --root . | complete)
  if $ready_out.exit_code != 0 {
    error make { msg: $"cairn implementation-ready failed: ($ready_out.stderr | str trim)" }
  }
  let ready = ($ready_out.stdout | from json)
  let selected = ($ready.selection? | default [])
  mut enqueued = []
  for item in $selected {
    let slug = ($item.change | str trim)
    let fp_path = $".cairn/changes/($slug)/footprint.json"
    let units = if ($fp_path | path exists) {
      (open $fp_path | get -o units | default [])
    } else {
      []
    }
    let touches_tcb = ($units | any {|u| $TCB_PREFIXES | any {|p| $u | str starts-with $p } })
    let caps = if $touches_tcb {
      ["--cap", "aspen-core", "--cap", "mantle-no-nix", "--cap", "tcb-human-ban5-required"]
    } else {
      ["--cap", "aspen-core", "--cap", "mantle-no-nix", "--cap", "autonomous-non-tcb"]
    }
    let item_id = $"cairn-($slug)"
    let res = (^lattice queue enqueue --data-dir $dir --queue $QUEUE_NAME --item-id $item_id --workflow $SELF_BUILD_WORKFLOW --run-id ($run_id | into string) --node-id "7" ...$caps --output json | complete)
    if $res.exit_code != 0 {
      error make { msg: $"lattice queue enqueue failed for ($item_id): ($res.stderr | str trim) ($res.stdout | str trim)" }
    }
    $enqueued = ($enqueued | append {
      item_id: $item_id
      change: $slug
      units: $units
      touches_tcb: $touches_tcb
      queue_result: ($res.stdout | from json)
    })
  }
  {
    schema: "kiln2.lattice-ouroboros-enqueue.v1"
    queue: $QUEUE_NAME
    workflow: $SELF_BUILD_WORKFLOW
    enqueued_count: ($enqueued | length)
    items: $enqueued
  } | to json --indent 2 | print
}

# Execute one Lattice-owned Cairn self-build run and return its persisted JSON summary.
def "main run" [--data-dir: string = "", --wave: string = "6"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let res = (^lattice run --data-dir $dir $SELF_BUILD_WORKFLOW --allow-local-effects --output json --attr "repo=OnixResearch/kiln2" --attr $"wave=($wave)" | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice run failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Run one Lattice scheduler-daemon evaluation tick against the persistent store.
def "main scheduler-tick" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let res = (^lattice scheduler-daemon --data-dir $dir | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice scheduler-daemon failed: ($res.stderr | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Grant hash-bound standalone effect authority for kiln2-cairn-self-build and emit config.ncl.
def "main grant" [--data-dir: string = "", --ttl: string = "72h"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let auth_path = ($dir | path join "authority.ncl")
  let cfg_path = ($dir | path join "config.ncl")
  let res = (^lattice authority grant $SELF_BUILD_WORKFLOW --data-dir $dir --ttl $ttl --output $auth_path --write-config $cfg_path | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice authority grant failed: ($res.stderr | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Start a durable Lattice orchestration round using the hash-bound authority config.ncl.
def "main orchestrate" [--data-dir: string = "", --actor: string = "brittonr"] {
  let dir = (resolve-data-dir $data_dir)
  let cfg_path = ($dir | path join "config.ncl")
  if not ($cfg_path | path exists) {
    error make { msg: $"missing Lattice config at ($cfg_path); run `nu scripts/lattice_ouroboros.nu grant` first" }
  }
  let res = (^lattice -c $cfg_path orchestration start --actor $actor $ORCHESTRATION_DEF --output json | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice orchestration start failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Inspect durable Lattice workflows, runs, and pending approvals.
def "main status" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  print "=== Lattice Stored Workflows ==="
  ^lattice workflow --data-dir $dir list
  print "=== Lattice Persisted Runs ==="
  ^lattice runs list --data-dir $dir
  print "=== Lattice Pending Approvals ==="
  let app = (^lattice approvals list --data-dir $dir | complete)
  if $app.exit_code == 0 {
    print ($app.stdout | str trim)
  } else {
    print "(none)"
  }
}

def main [] {
  ^nu $env.CURRENT_FILE --help
}
