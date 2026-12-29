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

def lattice-scope-args [dir: string]: nothing -> list<string> {
  let cfg_path = ($dir | path join "config.ncl")
  if ($cfg_path | path exists) {
    ["-c", $cfg_path]
  } else {
    ["--data-dir", $dir]
  }
}

# Import all Ouroboros & Cairn Lattice workflows into the persistent Lattice Redb store.
def "main sync" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let workflows = [
    "workflows/cairn-self-build.ncl"
    "workflows/ouroboros-bootstrap.ncl"
    "workflows/ouroboros-self-heal.ncl"
    "workflows/ouroboros-rollout.ncl"
    "workflows/rsi-campaign.ncl"
    "workflows/mantle-cas-bao.ncl"
  ]
  for wf in $workflows {
    let res = (^lattice ...$scope import $wf | complete)
    if $res.exit_code != 0 {
      error make { msg: $"lattice import failed for ($wf): ($res.stderr | str trim)" }
    }
    print ($res.stdout | str trim)
  }
  let val = (^lattice ...$scope orchestration validate $ORCHESTRATION_DEF | complete)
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
  let scope = (lattice-scope-args $dir)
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
    let res = (^lattice ...$scope queue enqueue --queue $QUEUE_NAME --item-id $item_id --workflow $SELF_BUILD_WORKFLOW --run-id ($run_id | into string) --node-id "7" ...$caps --output json | complete)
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

# Diagnose Lattice store, hash-bound config, and workflow readiness.
def "main doctor" [--data-dir: string = "", --output: string = "json"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let res = (^lattice ...$scope doctor --output $output | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice doctor failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Execute one Lattice-owned Cairn self-build run and return its persisted JSON summary.
def "main run" [--data-dir: string = "", --wave: string = "6"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let cfg_path = ($dir | path join "config.ncl")
  let scope = (lattice-scope-args $dir)
  let effect_args = if ($cfg_path | path exists) { [] } else { ["--allow-local-effects"] }
  let res = (^lattice ...$scope run $SELF_BUILD_WORKFLOW ...$effect_args --output json --attr "repo=OnixResearch/kiln2" --attr $"wave=($wave)" | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice run failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Run one Lattice scheduler-daemon evaluation tick against the persistent store.
def "main scheduler-tick" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let res = (^lattice ...$scope scheduler-daemon | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice scheduler-daemon failed: ($res.stderr | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Run one Lattice Ouroboros queue worker tick: scheduler evaluation, expired-lease reclaim,
# capability-matched queue lease, workflow execution, and digest-bound lease completion.
def "main worker-tick" [--data-dir: string = "", --worker-id: string = "kiln2-lattice-worker"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let cfg_path = ($dir | path join "config.ncl")
  let scope = (lattice-scope-args $dir)
  let effect_args = if ($cfg_path | path exists) { [] } else { ["--allow-local-effects"] }

  let sched_res = (^lattice ...$scope scheduler-daemon | complete)
  if $sched_res.exit_code != 0 {
    error make { msg: $"lattice scheduler-daemon failed: ($sched_res.stderr | str trim)" }
  }
  let scheduler_tick = {
    exit_code: $sched_res.exit_code
    stdout: ($sched_res.stdout | str trim)
  }

  let reclaim_res = (^lattice ...$scope queue reclaim --queue $QUEUE_NAME --output json | complete)
  if $reclaim_res.exit_code != 0 {
    error make { msg: $"lattice queue reclaim failed: ($reclaim_res.stderr | str trim) ($reclaim_res.stdout | str trim)" }
  }
  let reclaimed = ($reclaim_res.stdout | from json)

  let lease_res = (^lattice ...$scope queue lease --queue $QUEUE_NAME --worker-id $worker_id --cap aspen-core --cap mantle-no-nix --cap autonomous-non-tcb --max-concurrent 1 --lease-timeout-ms 120000 --output json | complete)
  if $lease_res.exit_code != 0 {
    error make { msg: $"lattice queue lease failed: ($lease_res.stderr | str trim) ($lease_res.stdout | str trim)" }
  }
  let lease_trim = ($lease_res.stdout | str trim)
  let leased_item = if ($lease_trim | is-empty) or ($lease_trim == "null") {
    null
  } else {
    $lease_trim | from json
  }

  if $leased_item == null {
    {
      schema: "kiln2.lattice-ouroboros-worker-tick.v1"
      scheduler_tick: $scheduler_tick
      reclaimed: $reclaimed
      leased_item: null
      run_status: "idle"
      completed: null
    } | to json --indent 2 | print
    return
  }

  let run_res = (^lattice ...$scope run $SELF_BUILD_WORKFLOW ...$effect_args --output json | complete)
  if $run_res.exit_code != 0 {
    error make { msg: $"lattice run ($SELF_BUILD_WORKFLOW) failed for leased item ($leased_item.item_id): ($run_res.stderr | str trim) ($run_res.stdout | str trim)" }
  }
  let run_stdout = ($run_res.stdout | str trim)
  let run_json = (try { $run_stdout | from json } catch { { raw: $run_stdout } })
  let run_status = ($run_json.status? | default "completed")

  let b3_out = ($run_stdout | ^b3sum --no-names | complete)
  if $b3_out.exit_code != 0 {
    error make { msg: $"b3sum failed computing output digest: ($b3_out.stderr | str trim)" }
  }
  let output_digest = $"blake3:($b3_out.stdout | str trim)"

  let comp_res = (^lattice ...$scope queue complete --item-id $leased_item.item_id --lease-token $leased_item.lease_token --output-digest $output_digest --output json | complete)
  if $comp_res.exit_code != 0 {
    error make { msg: $"lattice queue complete failed for ($leased_item.item_id): ($comp_res.stderr | str trim) ($comp_res.stdout | str trim)" }
  }
  let completed = ($comp_res.stdout | from json)

  {
    schema: "kiln2.lattice-ouroboros-worker-tick.v1"
    scheduler_tick: $scheduler_tick
    reclaimed: $reclaimed
    leased_item: $leased_item
    run_status: $run_status
    completed: $completed
  } | to json --indent 2 | print
}

# Grant hash-bound standalone effect authority for kiln2-cairn-self-build and emit config.ncl.
def "main grant" [--data-dir: string = "", --ttl: string = "30d"] {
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
  let scope = (lattice-scope-args $dir)
  print "=== Lattice Stored Workflows ==="
  ^lattice ...$scope workflow list
  print "=== Lattice Persisted Runs ==="
  ^lattice ...$scope runs list
  print "=== Lattice Pending Approvals ==="
  let app = (^lattice ...$scope approvals list | complete)
  if $app.exit_code == 0 {
    print ($app.stdout | str trim)
  } else {
    print "(none)"
  }
}

def main [] {
  ^nu $env.CURRENT_FILE --help
}
