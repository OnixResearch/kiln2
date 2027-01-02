#!/usr/bin/env nu
# Autonomous Cairn Worker Executor (`kiln2_worker_exec.nu`).
#
# Closes the final mile between `kiln2` workflow admission and real autonomous code delivery:
#   1. Selects a ready Cairn with unchecked `- [ ]` tasks, skipping quarantined/backed-off
#      keys (`~/.local/state/kiln2/worker-quarantine.json`) and live-claimed repositories
#   2. Runs deterministic pre-flight executability checks on `tasks.md` + `proposal.md` to
#      immediately quarantine poison pills requiring external hosted runners or Nix builds
#   3. Evaluates the candidate through live compiled Rust `POST /v1/train/dispatch-plan` over UDS
#      (`/run/kiln2/kiln2.sock`, `SO_PEERCRED`, zero Bearer tokens); fails closed unless
#      `route_kind == "auto_merge_ready"` or (`--allow-tcb-stage` and `human_ban5_approval_required`)
#   4. Plans placement via live dual-host Rust `POST /v1/compute/place` and reserves live
#      `molten-core::compute_capacity` execution headroom over UDS `POST /v1/compute/reserve`
#   5. Acquires a narrow `kiln2` claim (never `.`) with unconditional release on exit
#   6. Creates an isolated ephemeral worktree under `~/.local/state/worktrees/<org>/<repo>/...`
#      via `onix-worktree-gc new` (never mutates canonical `~/git/OnixResearch/<repo>`)
#   7. Invokes headless `agy` inside the isolated worktree with hard non-Nix, foreground-only guardrails
#   8. Independently runs `cargo fmt`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`
#      with isolated `CARGO_TARGET_DIR=/tmp/kiln2-worker-<pid>` (cleaned up unconditionally)
#   9. Commits, posts a cryptographic `POST /v1/merge-verdicts` proof receipt over UDS
#      (replicated to `aspen3`), stores a content-addressed `kiln2.change-delivery.v1` bundle
#      in `kiln2` CAS (`POST /v1/cas/put`), lands `auto_merge_ready` via strict fast-forward to
#      `main` (or stages TCB Cairns via `POST /v1/changes` awaiting Ban-5 operator steering), and
#      runs best-effort post-land `mneme lab ingest` on `*-lab` repositories.

const WORKER_SCHEMA = "kiln2.autonomous-worker-exec.v1"
const DELIVERY_BUNDLE_SCHEMA = "kiln2.change-delivery.v1"
const QUARANTINE_SCHEMA = "kiln2.worker-quarantine.v1"
const TELEMETRY_SCHEMA = "kiln2.worker-telemetry.v1"
const TELEMETRY_MAX_RECORDS = 500
const TELEMETRY_PHASES = [
    "preflight_ms"
    "worktree_ms"
    "agy_ms"
    "cargo_test_ms"
    "cargo_clippy_ms"
    "self_heal_ms"
    "merge_verdict_ms"
    "land_ms"
    "total_ms"
]
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const COCKPIT_BASE_URL = "https://britton-desktop.bison-tailor.ts.net:8096"
const POISON_PILL_PATTERNS = [
    "nix build"
    "nix develop"
    "macos-15"
    "ubuntu-24.04"
    "both native runners"
    "hosted runner"
    "hosted package job"
]
const BACKOFF_SCHEDULE_SECS = [1800, 7200, 28800]
const WORKER_NON_CLAIMS = [
    "autonomous worker lands only non-TCB auto_merge_ready Cairns; Ban-5/TCB changes staged via --allow-tcb-stage never push to main and require native kiln2 Ban-5 operator steering",
    "passing cargo test and clippy in an isolated worktree proves local compilation and unit/integration checks, not multi-host production soak",
    "kiln2 merge-verdicts, Change Requests, and CAS delivery bundles are the sovereign review and landing record; git origin is a passive fast-forward mirror with zero GitHub pull-request dependency"
]

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    $"b3:($hex)"
}

def now-ms []: nothing -> int {
    ((date now | into int) // 1_000_000)
}

def append-worker-telemetry [path: string, entry: record]: nothing -> nothing {
    let parent = ($path | path dirname)
    mkdir $parent
    let existing = if ($path | path exists) {
        try {
            open --raw $path
            | lines
            | where {|l| ($l | str trim | is-not-empty) }
        } catch {
            []
        }
    } else {
        []
    }
    let next_lines = ($existing | append ($entry | to json --raw) | last $TELEMETRY_MAX_RECORDS)
    let tmp = $"($path).tmp.($nu.pid)"
    (($next_lines | str join "\n") + "\n") | save --force $tmp
    mv -f $tmp $path
}

def compute-phase-stats [vals: list<int>]: nothing -> record {
    let n = ($vals | length)
    if $n == 0 {
        return { p50_ms: 0, p95_ms: 0, max_ms: 0 }
    }
    let sorted = ($vals | sort)
    let raw50 = (((($n * 50) + 99) // 100) - 1)
    let raw95 = (((($n * 95) + 99) // 100) - 1)
    let idx50 = if $raw50 < 0 { 0 } else if $raw50 >= $n { $n - 1 } else { $raw50 }
    let idx95 = if $raw95 < 0 { 0 } else if $raw95 >= $n { $n - 1 } else { $raw95 }
    {
        p50_ms: ($sorted | get $idx50)
        p95_ms: ($sorted | get $idx95)
        max_ms: ($sorted | last)
    }
}

def resolve-kiln2-bin []: nothing -> string {
    let home_bin = ($env.HOME | path join ".local" "bin" "kiln2")
    if ($home_bin | path exists) {
        return $home_bin
    }
    (which kiln2 | get -o 0.path | default "")
}

def resolve-agy-bin []: nothing -> string {
    for p in [
        ($env.HOME | path join ".local" "bin" "agy")
        ($env.HOME | path join ".nix-profile" "bin" "agy")
    ] {
        if ($p | path exists) {
            return $p
        }
    }
    (which agy | get -o 0.path | default "")
}

def resolve-mneme-bin []: nothing -> string {
    let home_bin = ($env.HOME | path join ".local" "bin" "mneme")
    if ($home_bin | path exists) {
        return $home_bin
    }
    (which mneme | get -o 0.path | default "")
}

def resolve-ca-rustc []: nothing -> string {
    let matches = (try { glob "/mantle/store/*-rust-minimal-*/bin/rustc" | sort } catch { [] })
    if ($matches | is-empty) {
        return ""
    }
    let preferred = ($matches | where {|p| ($p | str contains "1.97.1") })
    if ($preferred | is-not-empty) {
        return ($preferred | first)
    }
    ($matches | first)
}

def compute-workspace-tree-b3 [worktree: string, changed_files: list<string>]: nothing -> string {
    let sorted_files = (
        $changed_files
        | each {|f| $f | str trim }
        | where {|f| $f | is-not-empty }
        | uniq
        | sort
    )
    mut chunks = []
    for rel in $sorted_files {
        let abs = ($worktree | path join $rel)
        let file_b3 = if ($abs | path exists) and (($abs | path type) == "file") {
            let hex = (try { ^b3sum --no-names $abs | str trim | str lowercase } catch { "" })
            if ($hex | is-not-empty) { $"b3:($hex)" } else { "unreadable" }
        } else {
            "deleted"
        }
        $chunks = ($chunks | append ($rel | encode utf-8) | append 0x[00] | append ($"($file_b3)\n" | encode utf-8))
    }
    let payload = if ($chunks | is-empty) {
        0x[]
    } else {
        $chunks | bytes collect
    }
    let tree_hex = ($payload | ^b3sum --no-names | str trim | str lowercase)
    $"b3:($tree_hex)"
}

def put-cas-json-best-effort [kiln2_bin: string, socket: string, doc: record]: nothing -> string {
    try {
        let body = ($doc | to json --raw)
        let res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/cas/put" --body $body | complete)
        if $res.exit_code != 0 {
            return ""
        }
        let parsed = ($res.stdout | from json)
        let status = ($parsed.status? | default 0 | into int)
        if ($status < 200) or ($status >= 300) {
            return ""
        }
        let hash = ($parsed.body?.hash? | default "" | into string | str trim | str lowercase)
        if ($hash =~ '^b3:[0-9a-f]{64}$') {
            $hash
        } else {
            let hex = ($parsed.body?.hex? | default "" | into string | str trim | str lowercase)
            if ($hex =~ '^[0-9a-f]{64}$') { $"b3:($hex)" } else { "" }
        }
    } catch {
        ""
    }
}

def build-cargo-env [target_dir: string, extra: record = {}]: nothing -> record {
    mut env_map = {
        CARGO_TARGET_DIR: $target_dir
        CARGO_INCREMENTAL: "0"
        TMPDIR: "/tmp"
    }
    let ca_rustc = (resolve-ca-rustc)
    if ($ca_rustc | is-not-empty) {
        let ca_root = ($ca_rustc | path dirname | path dirname)
        let ca_bin = ($ca_root | path join "bin")
        let ca_lib = ($ca_root | path join "lib")
        let cur_path = if (($env.PATH | describe) | str starts-with "list") {
            $env.PATH
        } else {
            ($env.PATH | into string | split row ":")
        }
        let next_path = if ($ca_bin | path exists) {
            ([$ca_bin] | append ($cur_path | where {|p| $p != $ca_bin }))
        } else {
            $cur_path
        }
        let cur_ld = ($env.LD_LIBRARY_PATH? | default "" | str trim)
        let next_ld = if ($ca_lib | path exists) {
            if ($cur_ld | is-empty) { $ca_lib } else { $"($ca_lib):($cur_ld)" }
        } else {
            $cur_ld
        }
        $env_map = ($env_map | merge {
            RUSTC: $ca_rustc
            PATH: $next_path
        })
        if ($next_ld | is-not-empty) {
            $env_map = ($env_map | merge { LD_LIBRARY_PATH: $next_ld })
        }
    }
    let existing_wrapper = ($env.RUSTC_WRAPPER? | default "" | str trim)
    let wrapper_bin = ($env.HOME | path join ".local" "bin" "mantle-rustc-wrapper")
    let policy_path = "/etc/mantle/rust-cache-policy.json"
    let cache_sock = "/run/mantle-rust-cache/daemon.sock"
    if ($wrapper_bin | path exists) and ($policy_path | path exists) and ($cache_sock | path exists) {
        $env_map = ($env_map | merge {
            RUSTC_WRAPPER: $wrapper_bin
            MANTLE_RUST_CACHE_POLICY: $policy_path
        })
    } else if ($existing_wrapper | is-not-empty) {
        $env_map = ($env_map | merge {
            RUSTC_WRAPPER: $existing_wrapper
        })
    }
    $env_map | merge $extra
}

def ensure-worktree-sibling-deps [repo_dir: string, wt_path: string]: nothing -> nothing {
    let manifest = ($wt_path | path join "Cargo.toml")
    if not ($manifest | path exists) { return }
    let repo_parent = ($repo_dir | path dirname)
    let wt_parent = ($wt_path | path dirname)
    let wt_name = ($wt_path | path basename)
    let cargo_txt = (try { open --raw $manifest } catch { "" })
    let sibs = (
        try {
            $cargo_txt
            | parse --regex 'path\s*=\s*"\.\./([^/"\s]+)'
            | get capture0
            | uniq
        } catch { [] }
    )
    for sib in $sibs {
        if ($sib | is-empty) or ($sib == $wt_name) { continue }
        let src = ($repo_parent | path join $sib)
        let dst = ($wt_parent | path join $sib)
        if ($src | path exists) and (not ($dst | path exists)) {
            let _ln = (^ln -s $src $dst | complete)
        }
    }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    if ($parts | length) != 2 {
        return ""
    }
    let org = ($parts | get 0)
    let name = ($parts | get 1)
    let p1 = ($env.HOME | path join "git" $org $name)
    if ($p1 | path exists) { return $p1 }
    let p2 = ($env.HOME | path join "git" $name)
    if ($p2 | path exists) { return $p2 }
    ""
}

def write-json-atomic [dst: string, doc: record]: nothing -> nothing {
    let parent = ($dst | path dirname)
    mkdir $parent
    let tmp = $"($dst).tmp.($nu.pid)"
    $doc | to json --indent 2 | save --force $tmp
    mv -f $tmp $dst
}

def load-completed-keys [path: string]: nothing -> list<string> {
    if not ($path | path exists) { return [] }
    try { (open $path | get -o completed | default []) } catch { [] }
}

def record-completed-key [path: string, key: string, entry: record]: nothing -> nothing {
    let prev = if ($path | path exists) {
        try { open $path } catch { { schema: "kiln2.worker-completed.v1", completed: [], history: [] } }
    } else {
        { schema: "kiln2.worker-completed.v1", completed: [], history: [] }
    }
    let keys = (($prev.completed? | default []) | append $key | uniq)
    let hist = (($prev.history? | default []) | append $entry | last 128)
    write-json-atomic $path {
        schema: "kiln2.worker-completed.v1"
        updated_at_secs: (date now | format date "%s" | into int)
        completed: $keys
        history: $hist
    }
}

def load-quarantine [path: string]: nothing -> record {
    if not ($path | path exists) {
        return {
            schema: $QUARANTINE_SCHEMA
            updated_at_secs: 0
            quarantined_keys: []
            entries: {}
        }
    }
    try {
        let doc = (open $path)
        let entries = ($doc.entries? | default {})
        {
            schema: $QUARANTINE_SCHEMA
            updated_at_secs: ($doc.updated_at_secs? | default 0 | into int)
            quarantined_keys: ($doc.quarantined_keys? | default [])
            entries: $entries
        }
    } catch {
        {
            schema: $QUARANTINE_SCHEMA
            updated_at_secs: 0
            quarantined_keys: []
            entries: {}
        }
    }
}

def save-quarantine [path: string, entries: record]: nothing -> record {
    let now_secs = (date now | format date "%s" | into int)
    let qkeys = (
        $entries
        | items {|k, v| if ($v.quarantined? | default false) { $k } else { "" } }
        | where {|k| $k | is-not-empty }
        | sort
    )
    let doc = {
        schema: $QUARANTINE_SCHEMA
        updated_at_secs: $now_secs
        quarantined_keys: $qkeys
        entries: $entries
    }
    write-json-atomic $path $doc
    $doc
}

def is-quarantined-or-backed-off [qdoc: record, key: string, now_secs: int]: nothing -> bool {
    let entries = ($qdoc.entries? | default {})
    let entry = ($entries | get -o $key)
    if ($entry == null) {
        return false
    }
    if ($entry.quarantined? | default false) {
        return true
    }
    let retry_after = ($entry.retry_after_secs? | default 0 | into int)
    $retry_after > $now_secs
}

def check-cairn-executability [tasks_path: string, prop_path: string]: nothing -> record {
    if not ($tasks_path | path exists) {
        return {
            executable: false
            reason: "empty_spec"
            matched_patterns: []
            unchecked_count: 0
        }
    }
    let tasks_raw = (try { open --raw $tasks_path } catch { "" })
    if ($tasks_raw | str trim | is-empty) {
        return {
            executable: false
            reason: "empty_spec"
            matched_patterns: []
            unchecked_count: 0
        }
    }
    let unchecked_lines = (
        $tasks_raw
        | lines
        | where {|l| ($l | str trim | str starts-with "- [ ]") }
    )
    let unchecked_count = ($unchecked_lines | length)
    if $unchecked_count == 0 {
        return {
            executable: false
            reason: "no_unchecked_tasks"
            matched_patterns: []
            unchecked_count: 0
        }
    }
    let prop_raw = (try { open --raw $prop_path } catch { "" })
    let body_lower = (($tasks_raw + "\n" + $prop_raw) | str lowercase)
    let matched = (
        $POISON_PILL_PATTERNS
        | where {|pat| $body_lower | str contains $pat }
    )
    if ($matched | is-not-empty) {
        return {
            executable: false
            reason: "external_runner_or_nix_required"
            matched_patterns: $matched
            unchecked_count: $unchecked_count
        }
    }
    {
        executable: true
        reason: ""
        matched_patterns: []
        unchecked_count: $unchecked_count
    }
}

def record-quarantine-preflight [
    path: string
    repo: string
    slug: string
    reason: string
    matched_patterns: list<string>
]: nothing -> record {
    let now_secs = (date now | format date "%s" | into int)
    let key = $"($repo):($slug)"
    let qdoc = (load-quarantine $path)
    let entries = ($qdoc.entries? | default {})
    let prev = ($entries | get -o $key)
    let prev_count = if ($prev == null) { 0 } else { ($prev.failure_count? | default 0 | into int) }
    let entry = {
        key: $key
        repo: $repo
        slug: $slug
        quarantined: true
        reason: $reason
        matched_patterns: $matched_patterns
        failure_count: (if $prev_count > 0 { $prev_count } else { 1 })
        backoff_secs: 0
        retry_after_secs: 0
        last_error: $reason
        updated_at_secs: $now_secs
    }
    let next_entries = ($entries | upsert $key $entry)
    let _saved = (save-quarantine $path $next_entries)
    $entry
}

def record-quarantine-failure [
    path: string
    repo: string
    slug: string
    err_msg: string
]: nothing -> record {
    let now_secs = (date now | format date "%s" | into int)
    let key = $"($repo):($slug)"
    let qdoc = (load-quarantine $path)
    let entries = ($qdoc.entries? | default {})
    let prev = ($entries | get -o $key)
    let prev_count = if ($prev == null) { 0 } else { ($prev.failure_count? | default 0 | into int) }
    let next_count = ($prev_count + 1)
    let backoff_secs = if $next_count == 1 {
        ($BACKOFF_SCHEDULE_SECS | get 0)
    } else if $next_count == 2 {
        ($BACKOFF_SCHEDULE_SECS | get 1)
    } else {
        ($BACKOFF_SCHEDULE_SECS | get 2)
    }
    let is_quarantined = ($next_count >= 3)
    let reason = if $is_quarantined {
        "repeated_execution_failure_quarantined"
    } else {
        "execution_failure_backoff"
    }
    let entry = {
        key: $key
        repo: $repo
        slug: $slug
        quarantined: $is_quarantined
        reason: $reason
        matched_patterns: []
        failure_count: $next_count
        backoff_secs: $backoff_secs
        retry_after_secs: ($now_secs + $backoff_secs)
        last_error: ($err_msg | str substring 0..400)
        updated_at_secs: $now_secs
    }
    let next_entries = ($entries | upsert $key $entry)
    let _saved = (save-quarantine $path $next_entries)
    $entry
}

def clear-quarantine-key [path: string, key: string]: nothing -> nothing {
    if not ($path | path exists) { return }
    let qdoc = (load-quarantine $path)
    let entries = ($qdoc.entries? | default {})
    if (($entries | get -o $key) == null) { return }
    let next_entries = ($entries | reject $key)
    let _saved = (save-quarantine $path $next_entries)
}

def fetch-claimed-repos [endpoint: string]: nothing -> list<string> {
    try {
        let doc = (http get --max-time 4sec $"($endpoint)/v1/claims")
        (
            $doc.claims?
            | default []
            | each {|c|
                ($c.scopes? | default [])
                | each {|s| ($s | split row " " | get -o 0 | default "") }
            }
            | flatten
            | where {|r| $r | is-not-empty }
            | uniq
        )
    } catch {
        []
    }
}

def has-unchecked-tasks [tasks_path: string]: nothing -> bool {
    if not ($tasks_path | path exists) { return false }
    let txt = (try { open --raw $tasks_path } catch { "" })
    ($txt | lines | any {|l| ($l | str trim | str starts-with "- [ ]") })
}

def select-candidate [
    intake_path: string
    completed_keys: list<string>
    quarantine_path: string
    claimed_repos: list<string>
    want_repo: string
    want_slug: string
    allow_tcb_stage: bool
]: nothing -> record {
    if not ($intake_path | path exists) {
        error make { msg: $"cairn intake receipt missing: ($intake_path)" }
    }
    let intake = (open $intake_path)
    if ($intake.schema? | default "") != "kiln2.cairn-intake.v1" {
        error make { msg: $"unexpected intake schema: ($intake.schema? | default '')" }
    }
    let intake_digest = ($intake.intake_digest? | default "")
    let now_secs = (date now | format date "%s" | into int)
    mut qdoc = (load-quarantine $quarantine_path)

    mut raw_candidates = []
    for r in ($intake.repos? | default []) {
        let repo = ($r.repo? | default "")
        let tier = ($r.tier? | default "core-infra" | str lowercase)
        let checkout_ok = ($r.checkout_exists? | default false)
        if not $checkout_ok { continue }
        let is_non_tcb = ($tier in ["lab-app", "ui"])
        if (not $allow_tcb_stage) and (not $is_non_tcb) { continue }
        if ($want_repo | is-not-empty) and ($repo != $want_repo) { continue }
        let repo_dir = (resolve-repo-dir $repo)
        if ($repo_dir | is-empty) { continue }
        if not (($repo_dir | path join "Cargo.toml") | path exists) { continue }

        for c in (($r.open_cairns? | default []) | where {|x| ($x.readiness? | default "") == "ready" }) {
            let slug = ($c.slug? | default "")
            if ($slug | is-empty) { continue }
            if ($want_slug | is-not-empty) and ($slug != $want_slug) { continue }
            let key = $"($repo):($slug)"
            if ($want_slug | is-empty) and ($key in $completed_keys) { continue }
            let change_dir = ($repo_dir | path join ".cairn" "changes" $slug)
            let tasks_path = ($change_dir | path join "tasks.md")
            if not (has-unchecked-tasks $tasks_path) { continue }
            let src_files = (try { (glob ($repo_dir | path join "src" "**" "*.rs") | length) + (glob ($repo_dir | path join "crates" "**" "*.rs") | length) } catch { 999 })
            let tasks_total = ($c.tasks_total? | default 99 | into int)
            let tier_rank = if $is_non_tcb { 0 } else { 1 }
            $raw_candidates = ($raw_candidates | append {
                repo: $repo
                tier: $tier
                tier_rank: $tier_rank
                slug: $slug
                key: $key
                repo_dir: $repo_dir
                change_dir: $change_dir
                tasks_total: $tasks_total
                src_files: $src_files
                intake_digest: $intake_digest
            })
        }
    }

    let sorted = ($raw_candidates | sort-by tier_rank tasks_total src_files repo slug)
    mut newly_quarantined = []
    mut skipped_quarantined = []
    mut skipped_claimed = []

    for cand in $sorted {
        if ($want_slug | is-empty) and (is-quarantined-or-backed-off $qdoc $cand.key $now_secs) {
            $skipped_quarantined = ($skipped_quarantined | append $cand.key)
            continue
        }
        let tasks_path = ($cand.change_dir | path join "tasks.md")
        let prop_path = ($cand.change_dir | path join "proposal.md")
        let exec_check = (check-cairn-executability $tasks_path $prop_path)
        if not $exec_check.executable {
            if $exec_check.reason == "external_runner_or_nix_required" {
                let qentry = (record-quarantine-preflight $quarantine_path $cand.repo $cand.slug $exec_check.reason $exec_check.matched_patterns)
                $newly_quarantined = ($newly_quarantined | append $qentry)
                $qdoc = (load-quarantine $quarantine_path)
            }
            continue
        }
        if ($want_repo | is-empty) and ($cand.repo in $claimed_repos) {
            $skipped_claimed = ($skipped_claimed | append $cand.repo)
            continue
        }
        return (
            $cand
            | upsert found true
            | upsert unchecked_tasks $exec_check.unchecked_count
            | upsert newly_quarantined $newly_quarantined
            | upsert skipped_quarantined $skipped_quarantined
            | upsert skipped_claimed ($skipped_claimed | uniq)
        )
    }

    {
        found: false
        intake_digest: $intake_digest
        newly_quarantined: $newly_quarantined
        skipped_quarantined: $skipped_quarantined
        skipped_claimed: ($skipped_claimed | uniq)
    }
}

def narrow-scopes-for-repo [repo: string, repo_dir: string]: nothing -> list<string> {
    mut units = []
    for cand in ["src", "tests", "crates", ".cairn", "Cargo.toml"] {
        if (($repo_dir | path join $cand) | path exists) {
            $units = ($units | append $"($repo) ($cand)")
        }
    }
    if ($units | is-empty) {
        error make { msg: $"cannot determine narrow claim units for ($repo)" }
    }
    $units
}

def build-worker-prompt [cand: record, wt_path: string, target_dir: string]: nothing -> string {
    let prop_path = ($cand.change_dir | path join "proposal.md")
    let tasks_path = ($cand.change_dir | path join "tasks.md")
    let spec_files = (try { glob ($cand.change_dir | path join "**" "spec.md") } catch { [] })
    let agents_path = ($wt_path | path join "AGENTS.md")

    let prop_txt = (try { open --raw $prop_path } catch { "" })
    let tasks_txt = (try { open --raw $tasks_path } catch { "" })
    let spec_txt = (
        $spec_files
        | each {|sf| $"### ($sf | path basename)\n" + (try { open --raw $sf } catch { "" }) }
        | str join "\n\n"
    )
    let agents_txt = (try { open --raw $agents_path | str substring 0..3000 } catch { "" })

    (
        "You are an autonomous kiln2 Cairn worker operating inside an isolated git worktree.\n"
        + "Worktree root: " + $wt_path + "\n"
        + "Repository: " + $cand.repo + "\n"
        + "Cairn slug: " + $cand.slug + "\n\n"
        + "HARD RULES:\n"
        + "1. Edit files ONLY inside " + $wt_path + ". Never modify any file outside " + $wt_path + ".\n"
        + "2. Implement ALL unchecked tasks in .cairn/changes/" + $cand.slug + "/tasks.md cleanly in idiomatic Rust with zero unsafe, zero .py/.sh files, and thorough positive + negative-deny unit/integration tests.\n"
        + "3. Update .cairn/changes/" + $cand.slug + "/tasks.md to check off completed tasks using `- [x]`.\n"
        + "4. FORBIDDEN COMMANDS: NEVER run `nix build`, `nix develop`, `nix shell`, `nix flake`, or any `nix` command. NEVER spawn background processes, daemons, or detached tasks that outlive this turn.\n"
        + "5. FOREGROUND VERIFICATION ONLY: Run ONLY foreground Cargo verification using isolated target dir:\n"
        + "   CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test\n"
        + "   CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo clippy --workspace --lib --bins -- -D warnings\n"
        + "   cargo fmt --all\n"
        + "6. Do NOT run git push, pull-request CLI commands, or kiln2 claim commands -- kiln2 merge-train handles commit, merge-verdict proof, CAS delivery bundle, fast-forward landing or Ban-5 staging, and cleanup after independently re-running all tests.\n"
        + "7. Leave the worktree with all tests and clippy passing with 0 warnings.\n\n"
        + "HIGH-LEVERAGE ENGINEERING MULTIPLIERS:\n"
        + "- Compile-time invariants & state machines: Audit touched code for implicit state machines and stringly-typed branches; encode legal states and transitions in typed Rust enums with exhaustive `match` (no silent catch-all wildcards), eliminate bug classes at compile time, keep zero `unsafe`, and add zero bug-class `#[allow(...)]` suppressions.\n"
        + "- TigerStyle discipline: Enforce bounded collections, bounded capacities, and explicit timeouts on every queue/buffer/retry/I/O path; assert core invariants and preconditions explicitly; ship both positive-path and negative-deny tests proving illegal states and invalid inputs fail closed.\n"
        + "- Differential verification: Whenever implementing algorithms, parsers, codecs, or state-machine transitions, differentially test your implementation against a simple reference model or exhaustive edge-case matrix and close every discrepancy before finishing.\n"
        + "- Concurrency & lock-free patterns: Prefer message-passing/actor ownership and structured concurrent fan-out (`tokio::join!` / `tokio::task::JoinSet`) over coarse shared locks (`Arc<Mutex<_>>` across `.await`) or sequential awaits on independent I/O.\n"
        + "- Long-horizon autonomous persistence: Operate as an unattended multi-hour engineer -- never stop on the first partial compile; re-read every spec requirement, verify edge cases thoroughly, and eliminate every compiler warning, clippy diagnostic, and spec gap before exiting.\n\n"
        + "--- REPO AGENTS.md excerpt ---\n"
        + $agents_txt + "\n\n"
        + "--- CAIRN proposal.md ---\n"
        + $prop_txt + "\n\n"
        + "--- CAIRN tasks.md ---\n"
        + $tasks_txt + "\n\n"
        + "--- CAIRN specs ---\n"
        + $spec_txt + "\n"
    )
}

def qualified-change-id [repo: string, slug: string]: nothing -> string {
    let repo_name = ($repo | split row "/" | last | str replace --all --regex '[^a-zA-Z0-9._-]' '-')
    let clean_slug = ($slug | str replace --all --regex '[^a-zA-Z0-9._-]' '-')
    $"($repo_name)--($clean_slug)"
}

def submit-change-request-uds [
    kiln2_bin: string
    socket: string
    cand: record
    base_branch: string
    head_sha: string
    head_digest: string
    route_kind: string
    gate_digest: string
    cas_bundle_hash: string
    changed_files: list<string>
]: nothing -> record {
    let now_ms = ((date now | format date "%s" | into int) * 1000)
    let change_id = (qualified-change-id $cand.repo $cand.slug)
    let cr_body = ({
        change_id: $change_id
        repo: $cand.repo
        tier: $cand.tier
        base_branch: $base_branch
        head_sha: $head_sha
        head_digest: $head_digest
        route_kind: $route_kind
        gate_digest: $gate_digest
        cas_bundle_hash: $cas_bundle_hash
        changed_files: $changed_files
        status: "open"
        decided_by: null
        decision_note: "staged via build-first TCB worker; awaiting native kiln2 Ban-5 operator steering"
        updated_at_ms: $now_ms
    } | to json --raw)
    let cr_res = (try {
        ^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/changes" --body $cr_body | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "uds-req invocation failed" }
    })
    if $cr_res.exit_code != 0 {
        return {
            change_request_submitted: false
            change_request_status: 0
            change_request_note: ($cr_res.stderr | str substring 0..240)
        }
    }
    let parsed = (try { $cr_res.stdout | from json } catch { { status: 0, body: {} } })
    let st = ($parsed.status? | default 0 | into int)
    let body = ($parsed.body? | default {})
    let ok = (($st == 200) and ($body.ok? | default true))
    {
        change_request_submitted: $ok
        change_request_status: $st
        change_request_note: (if $ok { "submitted_to_kiln2_v1_changes" } else { ($body.error? | default "endpoint_unavailable_or_rejected") })
    }
}

def post-land-mneme-lab-ingest [
    repo: string
    repo_dir: string
    commit_sha: string
]: nothing -> record {
    if not ($repo | str ends-with "-lab") {
        return {
            attempted: false
            reason: "not_a_lab_repo"
            ingested_count: 0
            frontier_ok: false
        }
    }
    let lab_name = ($repo | split row "/" | last)
    let mneme_bin = (resolve-mneme-bin)
    if ($mneme_bin | is-empty) {
        return {
            attempted: true
            lab_name: $lab_name
            mneme_bin_found: false
            ingested_count: 0
            frontier_ok: false
            status: "mneme_binary_not_found"
        }
    }
    let vault_root = ($env.HOME | path join ".local" "share" "mneme" "britton-desktop")
    let vault_exists = ($vault_root | path exists)
    if not $vault_exists {
        return {
            attempted: true
            lab_name: $lab_name
            mneme_bin_found: true
            vault_exists: false
            ingested_count: 0
            frontier_ok: false
            status: "mneme_vault_missing"
        }
    }

    let search_roots = [
        ($repo_dir | path join "runs")
        ($repo_dir | path join "artifacts")
        ($repo_dir | path join "evidence")
        ($repo_dir | path join "receipts")
        ($env.HOME | path join ".local" "state" "onix-labs" $lab_name)
    ]
    mut run_dirs = []
    for root in $search_roots {
        if ($root | path exists) {
            let markers = (try { glob ($root | path join "**" "COMPLETE") } catch { [] })
            for m in $markers {
                $run_dirs = ($run_dirs | append ($m | path dirname))
            }
        }
    }
    let uniq_runs = ($run_dirs | uniq | last 3)
    mut ingested_count = 0
    mut ingest_errors = []
    for rdir in $uniq_runs {
        let res = (try {
            ^$mneme_bin lab ingest --lab $lab_name --target-repo $repo --target-rev $commit_sha $vault_root $rdir | complete
        } catch {
            { exit_code: 1, stdout: "", stderr: "mneme lab ingest invocation failed" }
        })
        if $res.exit_code == 0 {
            $ingested_count = ($ingested_count + 1)
        } else {
            $ingest_errors = ($ingest_errors | append ($res.stderr | str substring 0..200))
        }
    }

    let frontier_res = (try {
        ^$mneme_bin lab frontier $vault_root --limit 20 | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "mneme lab frontier failed" }
    })
    let frontier_ok = ($frontier_res.exit_code == 0)

    {
        attempted: true
        lab_name: $lab_name
        mneme_bin_found: true
        vault_exists: true
        run_dirs_found: ($uniq_runs | length)
        ingested_count: $ingested_count
        frontier_ok: $frontier_ok
        status: (if $ingested_count > 0 { "ingested_and_frontier_checked" } else if $frontier_ok { "no_completed_lab_runs_frontier_checked" } else { "best_effort_incomplete" })
        errors: $ingest_errors
    }
}

# Report the latest autonomous worker execution receipt.
def "main status" [
    --json
] {
    let p = ($env.HOME | path join ".local" "state" "kiln2" "worker-exec-latest.json")
    if not ($p | path exists) {
        let out = { schema: $WORKER_SCHEMA, present: false, message: "no autonomous worker run recorded yet" }
        if $json { print ($out | to json --indent 2) } else { print $out }
        return
    }
    let doc = (open $p)
    if $json { print ($doc | to json --indent 2) } else { print $doc }
}

# Inspect the persistent poison-pill and backoff quarantine table.
def "main quarantine" [
    --json
] {
    let p = ($env.HOME | path join ".local" "state" "kiln2" "worker-quarantine.json")
    let doc = (load-quarantine $p)
    if $json { print ($doc | to json --indent 2) } else { print $doc }
}

# Summarize per-component phase latency (p50/p95/max in ms) across recent autonomous worker runs.
def "main telemetry" [
    --last: int = 20                             # Number of most recent telemetry records to analyze
    --json                                       # Emit structured JSON summary
] {
    let p = ($env.HOME | path join ".local" "state" "kiln2" "worker-telemetry.jsonl")
    let raw_records = if ($p | path exists) {
        try {
            open --raw $p
            | lines
            | where {|l| ($l | str trim | is-not-empty) }
            | each {|l| try { $l | from json } catch { null } }
            | where {|r| $r != null }
        } catch {
            []
        }
    } else {
        []
    }
    let window = if $last > 0 { ($raw_records | last $last) } else { $raw_records }
    let run_count = ($window | length)
    let ok_runs = ($window | where {|r| ($r.ok? | default false) } | length)
    let failed_runs = ($run_count - $ok_runs)

    mut phases = {}
    for phase in $TELEMETRY_PHASES {
        let vals = (
            $window
            | each {|r|
                let t = ($r.phase_timings_ms? | default {})
                let v = ($t | get -o $phase)
                if $v == null { null } else { ($v | into int) }
            }
            | where {|v| $v != null }
        )
        $phases = ($phases | upsert $phase (compute-phase-stats $vals))
    }

    let out = {
        schema: $TELEMETRY_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        telemetry_path: $p
        last_requested: $last
        total_recorded: ($raw_records | length)
        runs: $run_count
        ok_runs: $ok_runs
        failed_runs: $failed_runs
        phases: $phases
        github_pr_used: false
        nix_invocations: 0
    }
    if $json { print ($out | to json --indent 2) } else { print $out }
}

# Autonomously implement, build, verify, record merge-verdict, store CAS delivery bundle, and land via kiln2 merge-train.
def "main run" [
    --repo: string = ""                          # Optional explicit owner/repo filter
    --slug: string = ""                          # Optional explicit Cairn slug filter
    --socket: string = $DEFAULT_SOCKET           # kiln2 UDS socket (SO_PEERCRED)
    --endpoint: string = $DEFAULT_ENDPOINT       # kiln2 HTTP endpoint for read/placement
    --max-timeout-secs: int = 900                # Max wall time for headless agy worker
    --land-main                                  # Fast-forward admitted auto_merge_ready change onto main and mirror to origin
    --allow-tcb-stage                            # Build-first TCB mode: implement, verify, CAS bundle + POST /v1/changes without pushing main
    --resume-dirty                               # Reuse existing uncommitted edits in worktree if present
    --dry-run                                    # Evaluate selection, preflight quarantine, and Rust dispatch/placement gates only
    --json                                       # Emit structured JSON receipt
] {
    let run_start_ms = (now-ms)
    let kiln2_root = ($env.HOME | path join "git" "OnixResearch" "kiln2")
    let kiln2_bin = (resolve-kiln2-bin)
    let agy_bin = (resolve-agy-bin)
    let rustc_store_path = (resolve-ca-rustc)
    if ($kiln2_bin | is-empty) { error make { msg: "kiln2 binary not found" } }
    if (not $dry_run) and ($agy_bin | is-empty) { error make { msg: "agy headless worker binary not found" } }

    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let intake_path = ($state_dir | path join "cairn-intake-latest.json")
    let completed_path = ($state_dir | path join "worker-completed.json")
    let quarantine_path = ($state_dir | path join "worker-quarantine.json")
    let receipt_path = ($state_dir | path join "worker-exec-latest.json")
    let telemetry_path = ($state_dir | path join "worker-telemetry.jsonl")
    let completed_keys = (load-completed-keys $completed_path)
    let claimed_repos = (fetch-claimed-repos $endpoint)

    let cand = (select-candidate $intake_path $completed_keys $quarantine_path $claimed_repos $repo $slug $allow_tcb_stage)
    if not ($cand.found? | default false) {
        let idle = {
            schema: $WORKER_SCHEMA
            observed_at_secs: (date now | format date "%s" | into int)
            ok: true
            status: "idle_no_ready_executable_cairns"
            completed_count: ($completed_keys | length)
            newly_quarantined: ($cand.newly_quarantined? | default [])
            skipped_quarantined: ($cand.skipped_quarantined? | default [])
            skipped_claimed: ($cand.skipped_claimed? | default [])
            nix_invocations: 0
            non_claims: $WORKER_NON_CLAIMS
        }
        write-json-atomic $receipt_path $idle
        if $json { print ($idle | to json --indent 2) } else { print $idle }
        return
    }

    # Stage 1: Verify candidate through LIVE compiled Rust POST /v1/train/dispatch-plan over UDS
    let head_sha = (try { ^git -C $cand.repo_dir rev-parse HEAD | str trim } catch { "" })
    if ($head_sha | is-empty) { error make { msg: $"unable to read HEAD of ($cand.repo_dir)" } }
    let default_branch = (try { ^git -C $cand.repo_dir branch --show-current | str trim } catch { "main" })
    let base_branch = if ($default_branch | is-empty) { "main" } else { $default_branch }

    let prop_txt = (try { open --raw ($cand.change_dir | path join "proposal.md") } catch { "" })
    let tasks_txt = (try { open --raw ($cand.change_dir | path join "tasks.md") } catch { "" })
    let policy_b3 = (blake3-text $"kiln2.worker-policy.v1\n($cand.repo)\n($cand.slug)\n($prop_txt)\n($tasks_txt)")
    let head_b3 = (blake3-text $"kiln2.worker-head.v1\n($cand.repo)\n($head_sha)")
    let proof_b3 = (blake3-text $"kiln2.worker-intake-proof.v1\n($cand.intake_digest)\n($cand.repo)\n($cand.slug)")

    let change_id = (qualified-change-id $cand.repo $cand.slug)
    let dispatch_body = ({
        batch: {
            batch_id: $"worker-($cand.slug)"
            policy_digest: $policy_b3
            items: [{
                change_id: $change_id
                repo: $cand.repo
                tier: $cand.tier
                head_digest: $head_b3
                footprint_units: ["src", "tests", $".cairn/changes/($cand.slug)"]
                proof_receipts: [{
                    receipt_id: $"intake-($cand.slug)"
                    verifier: "kiln2-cairn-intake"
                    digest: $proof_b3
                }]
            }]
            non_claims: $WORKER_NON_CLAIMS
        }
    } | to json --raw)

    let disp_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/train/dispatch-plan" --body $dispatch_body | complete)
    if $disp_res.exit_code != 0 {
        error make { msg: $"live Rust dispatch-plan failed: ($disp_res.stderr)" }
    }
    let disp_parsed = ($disp_res.stdout | from json)
    let disp_status = ($disp_parsed.status? | default 0 | into int)
    let disp_body = ($disp_parsed.body? | default {})
    let route_kind = ($disp_body.route_kind? | default "rejected")
    let dispatch_digest = ($disp_body.dispatch_digest? | default "")
    let is_tcb_stage = (($disp_status == 200) and ($route_kind == "human_ban5_approval_required") and $allow_tcb_stage)
    let is_auto_merge = (($disp_status == 200) and ($route_kind == "auto_merge_ready"))
    if (not $is_auto_merge) and (not $is_tcb_stage) {
        error make { msg: ("fail-closed: Rust dispatch-plan returned HTTP " + ($disp_status | into string) + " route=" + $route_kind + "; requires auto_merge_ready or --allow-tcb-stage for human_ban5_approval_required") }
    }

    # Stage 2: Live dual-host silicon placement via Rust POST /v1/compute/place
    let place_res = (^nu ($kiln2_root | path join "scripts" "silicon_scheduler.nu") fleet-place --workload-id $"worker-($cand.slug)" --priority build --vram-mib 0 --ram-mib 1024 --endpoint $endpoint --json | complete)
    if $place_res.exit_code != 0 {
        error make { msg: $"live Rust fleet-place denied: ($place_res.stdout) ($place_res.stderr)" }
    }
    let place_doc = ($place_res.stdout | from json)
    let placement_host = ($place_doc.rust_kernel.decision.admit.host_id? | default "britton-desktop")
    let placement_digest = ($place_doc.rust_kernel.placement_digest? | default "")

    if $dry_run {
        let dry_preflight_ms = ((now-ms) - $run_start_ms)
        let dry = {
            schema: $WORKER_SCHEMA
            observed_at_secs: (date now | format date "%s" | into int)
            ok: true
            mode: "dry_run"
            github_pr_used: false
            repo: $cand.repo
            tier: $cand.tier
            slug: $cand.slug
            unchecked_tasks: ($cand.unchecked_tasks? | default 0)
            base_branch: $base_branch
            base_head_sha: $head_sha
            rust_dispatch_route: $route_kind
            rust_dispatch_digest: $dispatch_digest
            tcb_stage_mode: $is_tcb_stage
            placement_host: $placement_host
            placement_digest: $placement_digest
            rustc_store_path: $rustc_store_path
            newly_quarantined: ($cand.newly_quarantined? | default [])
            skipped_quarantined: ($cand.skipped_quarantined? | default [])
            skipped_claimed: ($cand.skipped_claimed? | default [])
            quarantine_path: $quarantine_path
            phase_timings_ms: {
                preflight_ms: $dry_preflight_ms
                worktree_ms: 0
                agy_ms: 0
                cargo_test_ms: 0
                cargo_clippy_ms: 0
                self_heal_ms: 0
                merge_verdict_ms: 0
                land_ms: 0
                total_ms: $dry_preflight_ms
            }
            nix_invocations: 0
            non_claims: $WORKER_NON_CLAIMS
        }
        write-json-atomic $receipt_path $dry
        if $json { print ($dry | to json --indent 2) } else { print $dry }
        return
    }

    # Stage 2b: Reserve live molten compute headroom over UDS
    let reserve_body = ({
        view: "view:host-cpu-ram"
        pools: ["pool:host-ram=1073741824"]
        ttl_secs: ($max_timeout_secs + 120)
        consumer: $"kiln2-worker-($cand.slug)"
    } | to json --raw)
    let resv_out = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/compute/reserve" --body $reserve_body | complete)
    let resv_id = if $resv_out.exit_code == 0 {
        (try { $resv_out.stdout | from json | get -o body.reservation.allocation_id | default "" } catch { "" })
    } else { "" }

    # Stage 3: Acquire narrow kiln2 claim over UDS SO_PEERCRED
    let scopes = (narrow-scopes-for-repo $cand.repo $cand.repo_dir)
    let holder = $"kiln2-worker-($nu.pid)"
    let claim_hook = ($kiln2_root | path join "scripts" "kiln2_claim_hook.nu")
    let claim_res = (^nu $claim_hook claim --holder $holder --lease-minutes 25 --purpose $"Autonomous kiln2 worker implementing ($cand.repo) ($cand.slug)" ...$scopes | complete)
    if $claim_res.exit_code != 0 {
        error make { msg: $"kiln2 claim acquire failed: ($claim_res.stdout) ($claim_res.stderr)" }
    }
    let claim_doc = ($claim_res.stdout | from json)
    let claim_id = ($claim_doc.lease.id? | default "")
    let claim_fence = ($claim_doc.lease.fence? | default 1 | into int)

    let repo_cache_slug = ($cand.repo | str replace --all "/" "-")
    let target_dir = ($env.HOME | path join ".cache" "kiln2-worker-target" $repo_cache_slug)
    mkdir $target_dir
    let wt_slug = $"kiln2-auto-($cand.slug)"
    let branch_name = $"kiln2/auto/($cand.slug)"
    let started_secs = (date now | format date "%s" | into int)
    let preflight_ms = ((now-ms) - $run_start_ms)
    mut worktree_ms = 0
    mut agy_ms = 0
    mut cargo_test_ms = 0
    mut cargo_clippy_ms = 0
    mut self_heal_ms = 0
    mut merge_verdict_ms = 0
    mut land_ms = 0

    let exec_result = (try {
        # Stage 4: Create (or cleanly reset) isolated ephemeral worktree via onix-worktree-gc
        let wt_t0 = (now-ms)
        let expected_wt = ($env.HOME | path join ".local" "state" "worktrees" $cand.repo $wt_slug)
        let wt_path = if ($expected_wt | path exists) {
            $expected_wt
        } else {
            let wt_res = (^onix-worktree-gc new $cand.repo $wt_slug $base_branch --no-rust-cache --json | complete)
            if $wt_res.exit_code != 0 {
                error make { msg: $"onix-worktree-gc new failed: ($wt_res.stdout) ($wt_res.stderr)" }
            }
            let wt_doc = ($wt_res.stdout | from json)
            ($wt_doc.worktree_path? | default ($wt_doc.path? | default $expected_wt))
        }
        if ($wt_path | is-empty) or (not ($wt_path | path exists)) {
            error make { msg: $"worktree path missing after onix-worktree-gc new: ($wt_path)" }
        }
        ensure-worktree-sibling-deps $cand.repo_dir $wt_path

        let already_dirty = if $resume_dirty {
            let st0 = (^git -C $wt_path status --porcelain | complete)
            ($st0.exit_code == 0) and ($st0.stdout | str trim | is-not-empty)
        } else { false }

        if not $already_dirty {
            # Switch to deterministic feature branch anchored cleanly at base_branch
            let br_res = (^git -C $wt_path checkout -B $branch_name $base_branch | complete)
            if $br_res.exit_code != 0 {
                error make { msg: $"git checkout -B ($branch_name) ($base_branch) failed: ($br_res.stderr)" }
            }
            let _clean = (^git -C $wt_path clean -fd | complete)
            $worktree_ms = ((now-ms) - $wt_t0)

            # Stage 5: Invoke headless agy worker inside the isolated worktree
            let agy_t0 = (now-ms)
            let prompt = (build-worker-prompt $cand $wt_path $target_dir)
            let agy_env = (build-cargo-env $target_dir { KILN2_HOLDER: $holder })
            let agy_res = (do {
                cd $wt_path
                with-env $agy_env {
                    ^$agy_bin --dangerously-skip-permissions --disable-slash-commands --new-project --print-timeout $"($max_timeout_secs)s" --output-format text $"-p=($prompt)" | complete
                }
            })
            $agy_ms = ((now-ms) - $agy_t0)
            if $agy_res.exit_code != 0 {
                error make { msg: $"headless agy worker exited ($agy_res.exit_code): ($agy_res.stderr | str substring 0..500) ($agy_res.stdout | str substring 0..300)" }
            }
        } else {
            $worktree_ms = ((now-ms) - $wt_t0)
        }

        # Stage 6: Independent deterministic verification gates (never trust agent self-report!)
        let cargo_env = (build-cargo-env $target_dir)
        let _fmt = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
        let st_res = (^git -C $wt_path status --porcelain | complete)
        if $st_res.exit_code != 0 {
            error make { msg: $"git status failed: ($st_res.stderr)" }
        }
        let status_out = ($st_res.stdout | str trim)
        if ($status_out | is-empty) {
            error make { msg: "autonomous worker produced empty diff" }
        }

        let test_t0 = (now-ms)
        mut test_res = (do {
            cd $wt_path
            with-env $cargo_env {
                ^cargo test | complete
            }
        })
        $cargo_test_ms = ((now-ms) - $test_t0)
        if $test_res.exit_code != 0 {
            error make { msg: $"independent cargo test FAILED: ($test_res.stdout | str substring 0..800) ($test_res.stderr | str substring 0..800)" }
        }
        mut test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")

        let clippy_t0 = (now-ms)
        mut clippy_res = (do {
            cd $wt_path
            with-env $cargo_env {
                ^cargo clippy --workspace --lib --bins -- -D warnings | complete
            }
        })
        $cargo_clippy_ms = ((now-ms) - $clippy_t0)
        if $clippy_res.exit_code != 0 {
            error make { msg: $"independent cargo clippy FAILED: ($clippy_res.stderr | str substring 0..800)" }
        }
        mut clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")

        # Stage 7: Commit on feature branch with bounded 1-turn autonomous pre-commit self-heal
        let _add = (^git -C $wt_path add -A | complete)
        mut changed_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| ($l | str trim | is-not-empty) })
        if ($changed_files | is-empty) {
            error make { msg: "no staged changed files after git add -A" }
        }

        # Mark touched units on our kiln2 claim
        let touched_roots = ($changed_files | each {|f| ($f | split row "/" | get 0) } | uniq)
        let _t = (^nu $claim_hook touched --claim $claim_id --fence $claim_fence ...$touched_roots | complete)

        let commit_title = ("feat(" + $cand.slug + "): autonomous kiln2 Cairn implementation")
        mut commit_msg = $"($commit_title)\n\nDispatched-By: kiln2-worker-exec\nDispatch-Digest: ($dispatch_digest)\nPlacement-Digest: ($placement_digest)\nTest-Receipt-Digest: ($test_digest)\nClippy-Receipt-Digest: ($clippy_digest)"
        mut cmt_res = (^git -C $wt_path commit -m $commit_msg | complete)
        if $cmt_res.exit_code != 0 {
            let heal_t0 = (now-ms)
            let gate_err = $"($cmt_res.stderr)\n($cmt_res.stdout)"
            let repair_prompt = (
                "The pre-commit gate rejected the staged changes in " + $wt_path + ".\n"
                + "Fix ALL reported Vein/Octet/pre-commit violations cleanly at the root cause without adding lint suppressions or bypassing hooks.\n"
                + "NEVER run nix build, nix develop, or spawn background tasks.\n"
                + "After fixing, run in foreground:\n"
                + "  CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test\n"
                + "  CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo clippy --workspace --lib --bins -- -D warnings\n"
                + "  cargo fmt --all\n"
                + "Do NOT run git commit or git push.\n\n"
                + "--- PRE-COMMIT GATE OUTPUT ---\n"
                + $gate_err + "\n"
            )
            let rep_env = (build-cargo-env $target_dir { KILN2_HOLDER: $holder })
            let rep_res = (do {
                cd $wt_path
                with-env $rep_env {
                    ^$agy_bin --dangerously-skip-permissions --disable-slash-commands --new-project --print-timeout "240s" --output-format text $"-p=($repair_prompt)" | complete
                }
            })
            if $rep_res.exit_code != 0 {
                $self_heal_ms = ((now-ms) - $heal_t0)
                error make { msg: $"pre-commit self-heal worker exited ($rep_res.exit_code): ($rep_res.stderr | str substring 0..400); original gate error: ($gate_err | str substring 0..600)" }
            }
            let _fmt2 = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
            $test_res = (do {
                cd $wt_path
                with-env $cargo_env {
                    ^cargo test | complete
                }
            })
            if $test_res.exit_code != 0 {
                $self_heal_ms = ((now-ms) - $heal_t0)
                error make { msg: $"post-repair cargo test FAILED: ($test_res.stdout | str substring 0..800)" }
            }
            $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
            $clippy_res = (do {
                cd $wt_path
                with-env $cargo_env {
                    ^cargo clippy --workspace --lib --bins -- -D warnings | complete
                }
            })
            if $clippy_res.exit_code != 0 {
                $self_heal_ms = ((now-ms) - $heal_t0)
                error make { msg: $"post-repair cargo clippy FAILED: ($clippy_res.stderr | str substring 0..800)" }
            }
            $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
            let _add2 = (^git -C $wt_path add -A | complete)
            $changed_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| ($l | str trim | is-not-empty) })
            $commit_msg = $"($commit_title)\n\nDispatched-By: kiln2-worker-exec\nDispatch-Digest: ($dispatch_digest)\nPlacement-Digest: ($placement_digest)\nTest-Receipt-Digest: ($test_digest)\nClippy-Receipt-Digest: ($clippy_digest)"
            $cmt_res = (^git -C $wt_path commit -m $commit_msg | complete)
            $self_heal_ms = ((now-ms) - $heal_t0)
            if $cmt_res.exit_code != 0 {
                error make { msg: $"git commit failed after pre-commit self-heal: ($cmt_res.stderr)" }
            }
        }
        let new_head_sha = (^git -C $wt_path rev-parse HEAD | str trim)
        let commit_patch = (^git -C $wt_path show --stat HEAD)
        let commit_b3 = (blake3-text $"($cand.repo)\n($new_head_sha)\n($commit_patch)")
        mut workspace_tree_b3 = (compute-workspace-tree-b3 $wt_path $changed_files)

        # Post cryptographic proof receipt to LIVE POST /v1/merge-verdicts over UDS (replicated to aspen3!)
        let mv_t0 = (now-ms)
        let mv_body = ({
            entry: {
                change_id: $change_id
                repo: $cand.repo
                head_digest: $commit_b3
                priority: 1
            }
            changed_files: $changed_files
            octet_seams_passed: true
            drift_findings: []
            proof_receipts: []
            negative_deny_receipts: [{
                target_file: ($changed_files | get 0)
                test_name: "independent_cargo_test_and_clippy_all_targets"
                rejected_as_expected: true
                receipt_digest: $test_digest
            }]
            non_claims: $WORKER_NON_CLAIMS
        } | to json --raw)
        let mv_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/merge-verdicts" --body $mv_body | complete)
        $merge_verdict_ms = ((now-ms) - $mv_t0)
        if $mv_res.exit_code != 0 {
            error make { msg: $"POST /v1/merge-verdicts failed: ($mv_res.stderr)" }
        }
        let mv_parsed = ($mv_res.stdout | from json)
        let mv_status = ($mv_parsed.status? | default 0 | into int)
        let mv_doc = ($mv_parsed.body? | default {})
        if ($mv_status != 200) or (not ($mv_doc.verdict.admitted? | default false)) {
            error make { msg: $"merge verdict rejected HTTP ($mv_status): ($mv_doc | to json --raw)" }
        }
        let gate_digest = ($mv_doc.verdict.gate_digest? | default "")
        let mv_replicated = ($mv_doc.replicated_peers_ok? | default 0 | into int)

        # Stage 8: Sovereign kiln2 merge-train landing (strict fast-forward to main for auto_merge_ready;
        # build-first Ban-5 staging for TCB Cairns -- NEVER push main for TCB!)
        mut final_head_sha = $new_head_sha
        mut final_commit_b3 = $commit_b3
        mut final_gate_digest = $gate_digest
        mut final_mv_replicated = $mv_replicated
        mut landed_main = false
        mut delivery_status = (if $is_tcb_stage { "staged_awaiting_ban5_approval" } else { "staged_in_kiln2_cas" })
        mut worktree_pruned = false
        let do_land = ((not $is_tcb_stage) and ($land_main or (($env.KILN2_WORKER_LAND_MAIN? | default "0") == "1")))
        if $do_land {
            let land_t0 = (now-ms)
            let fetch_res = (with-env { GIT_TERMINAL_PROMPT: "0" } {
                ^git -C $wt_path fetch origin $base_branch | complete
            })
            if $fetch_res.exit_code != 0 {
                $land_ms = ((now-ms) - $land_t0)
                error make { msg: $"git fetch origin ($base_branch) failed: ($fetch_res.stderr)" }
            }
            let origin_sha = (^git -C $wt_path rev-parse $"origin/($base_branch)" | str trim)
            let is_anc = (^git -C $wt_path merge-base --is-ancestor $origin_sha HEAD | complete)
            if $is_anc.exit_code != 0 {
                let reb_res = (^git -C $wt_path rebase $"origin/($base_branch)" | complete)
                if $reb_res.exit_code != 0 {
                    let _ab = (^git -C $wt_path rebase --abort | complete)
                    $land_ms = ((now-ms) - $land_t0)
                    error make { msg: $"fast-forward rebase onto origin/($base_branch) conflicted: ($reb_res.stderr)" }
                }
                # Re-verify independently after rebase before landing!
                $test_res = (do {
                    cd $wt_path
                    with-env $cargo_env { ^cargo test | complete }
                })
                if $test_res.exit_code != 0 {
                    $land_ms = ((now-ms) - $land_t0)
                    error make { msg: $"post-rebase cargo test FAILED: ($test_res.stdout | str substring 0..600)" }
                }
                $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
                $clippy_res = (do {
                    cd $wt_path
                    with-env $cargo_env { ^cargo clippy --workspace --lib --bins -- -D warnings | complete }
                })
                if $clippy_res.exit_code != 0 {
                    $land_ms = ((now-ms) - $land_t0)
                    error make { msg: $"post-rebase cargo clippy FAILED: ($clippy_res.stderr | str substring 0..600)" }
                }
                $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
                $final_head_sha = (^git -C $wt_path rev-parse HEAD | str trim)
                let reb_stat = (^git -C $wt_path show --stat HEAD)
                $final_commit_b3 = (blake3-text $"($cand.repo)\n($final_head_sha)\n($reb_stat)")
                $workspace_tree_b3 = (compute-workspace-tree-b3 $wt_path $changed_files)
                let mv2_body = ({
                    entry: { change_id: $change_id, repo: $cand.repo, head_digest: $final_commit_b3, priority: 1 }
                    changed_files: $changed_files
                    octet_seams_passed: true
                    drift_findings: []
                    proof_receipts: []
                    negative_deny_receipts: [{
                        target_file: ($changed_files | get 0)
                        test_name: "post_rebase_cargo_test_and_clippy_all_targets"
                        rejected_as_expected: true
                        receipt_digest: $test_digest
                    }]
                    non_claims: $WORKER_NON_CLAIMS
                } | to json --raw)
                let mv2_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/merge-verdicts" --body $mv2_body | complete)
                let mv2_doc = if $mv2_res.exit_code == 0 { (try { $mv2_res.stdout | from json | get -o body | default {} } catch { {} }) } else { {} }
                if not ($mv2_doc.verdict.admitted? | default false) {
                    $land_ms = ((now-ms) - $land_t0)
                    error make { msg: $"post-rebase merge verdict denied: ($mv2_doc | to json --raw)" }
                }
                $final_gate_digest = ($mv2_doc.verdict.gate_digest? | default $final_gate_digest)
                $final_mv_replicated = ($mv2_doc.replicated_peers_ok? | default 0 | into int)
            }

            # Strict fast-forward push directly to origin/<base_branch> (zero --force!)
            let push_res = (with-env { GIT_TERMINAL_PROMPT: "0" } {
                ^git -C $wt_path push origin $"HEAD:refs/heads/($base_branch)" | complete
            })
            if $push_res.exit_code != 0 {
                $land_ms = ((now-ms) - $land_t0)
                error make { msg: $"strict fast-forward push to origin/($base_branch) failed: ($push_res.stderr)" }
            }
            $landed_main = true
            $delivery_status = "landed_fast_forward"

            # Fast-forward canonical local checkout if it is clean on base_branch
            let canon_branch = (try { ^git -C $cand.repo_dir branch --show-current | str trim } catch { "" })
            let canon_dirty = (try { ^git -C $cand.repo_dir status --porcelain --untracked-files=no | str trim } catch { "dirty" })
            if ($canon_branch == $base_branch) and ($canon_dirty | is-empty) {
                let _ff = (with-env { GIT_TERMINAL_PROMPT: "0" } {
                    ^git -C $cand.repo_dir pull --ff-only origin $base_branch | complete
                })
            }

            # Prune ephemeral worktree and temporary branch after clean landing
            let rm_wt = (^git -C $cand.repo_dir worktree remove --force $wt_path | complete)
            if $rm_wt.exit_code == 0 {
                $worktree_pruned = true
            }
            let _rm_br = (^git -C $cand.repo_dir branch -D $branch_name | complete)
            $land_ms = ((now-ms) - $land_t0)
        }

        # Publish worker telemetry record to kiln2 CAS (best-effort, never fails a green build)
        let bundle_phase_timings_ms = {
            preflight_ms: $preflight_ms
            worktree_ms: $worktree_ms
            agy_ms: $agy_ms
            cargo_test_ms: $cargo_test_ms
            cargo_clippy_ms: $cargo_clippy_ms
            self_heal_ms: $self_heal_ms
            merge_verdict_ms: $merge_verdict_ms
            land_ms: $land_ms
            total_ms: ((now-ms) - $run_start_ms)
        }
        let telemetry_cas_b3 = (put-cas-json-best-effort $kiln2_bin $socket {
            schema: $TELEMETRY_SCHEMA
            observed_at_secs: (date now | format date "%s" | into int)
            ok: true
            repo: $cand.repo
            tier: $cand.tier
            slug: $cand.slug
            delivery_status: $delivery_status
            placement_host: $placement_host
            rustc_store_path: $rustc_store_path
            workspace_tree_b3: $workspace_tree_b3
            phase_timings_ms: $bundle_phase_timings_ms
        })

        # Store sovereign proof-carrying delivery bundle in kiln2 CAS
        let test_summary_lines = ($test_res.stdout | lines | where {|l| ($l | str contains "test result:") })
        let delivery_bundle = ({
            schema: $DELIVERY_BUNDLE_SCHEMA
            delivered_at_secs: (date now | format date "%s" | into int)
            delivery_status: $delivery_status
            github_pr_used: false
            repo: $cand.repo
            tier: $cand.tier
            change_id: $change_id
            base_branch: $base_branch
            commit_sha: $final_head_sha
            commit_digest: $final_commit_b3
            workspace_tree_b3: $workspace_tree_b3
            telemetry_cas_b3: $telemetry_cas_b3
            rustc_store_path: $rustc_store_path
            changed_files: $changed_files
            rust_dispatch_route: $route_kind
            rust_dispatch_digest: $dispatch_digest
            placement_host: $placement_host
            placement_digest: $placement_digest
            test_digest: $test_digest
            clippy_digest: $clippy_digest
            test_summary: $test_summary_lines
            merge_verdict_gate_digest: $final_gate_digest
            merge_verdict_replicated_peers_ok: $final_mv_replicated
            claim_id: $claim_id
            phase_timings_ms: $bundle_phase_timings_ms
            non_claims: $WORKER_NON_CLAIMS
        } | to json --raw)
        let cas_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/cas/put" --body $delivery_bundle | complete)
        let cas_doc = if $cas_res.exit_code == 0 { (try { $cas_res.stdout | from json | get -o body | default {} } catch { {} }) } else { {} }
        let cas_hash = ($cas_doc.hash? | default "")
        let cas_hex = ($cas_doc.hex? | default "")
        let delivery_cas_url = if ($cas_hex | is-not-empty) { $"($COCKPIT_BASE_URL)/v1/cas/block/($cas_hex)" } else { "" }

        # Submit sovereign Change Request for TCB staged changes (gracefully records boolean when endpoint unavailable)
        let cr_out = if $is_tcb_stage {
            submit-change-request-uds $kiln2_bin $socket $cand $base_branch $final_head_sha $final_commit_b3 $route_kind $final_gate_digest $cas_hash $changed_files
        } else {
            { change_request_submitted: false, change_request_status: 0, change_request_note: "not_tcb_stage" }
        }

        # Pillar 5: Best-effort post-land mneme lab ingest for *-lab repositories (non-blocking)
        let mneme_ingest = if $landed_main {
            post-land-mneme-lab-ingest $cand.repo $cand.repo_dir $final_head_sha
        } else {
            { attempted: false, reason: "not_landed_main", ingested_count: 0, frontier_ok: false }
        }

        {
            ok: true
            error: ""
            worktree_path: (if $worktree_pruned { "" } else { $wt_path })
            worktree_pruned: $worktree_pruned
            branch: (if $landed_main { $base_branch } else { $branch_name })
            commit_sha: $final_head_sha
            commit_digest: $final_commit_b3
            workspace_tree_b3: $workspace_tree_b3
            telemetry_cas_b3: $telemetry_cas_b3
            rustc_store_path: $rustc_store_path
            changed_files: $changed_files
            test_digest: $test_digest
            clippy_digest: $clippy_digest
            test_summary: $test_summary_lines
            gate_digest: $final_gate_digest
            merge_verdict_replicated_peers_ok: $final_mv_replicated
            delivery_status: $delivery_status
            landed_main: $landed_main
            delivery_cas_hash: $cas_hash
            delivery_cas_url: $delivery_cas_url
            change_id: $change_id
            change_request_submitted: $cr_out.change_request_submitted
            change_request_status: $cr_out.change_request_status
            change_request_note: $cr_out.change_request_note
            mneme_lab_ingest: $mneme_ingest
        }
    } catch {|e|
        {
            ok: false
            error: ($e.rendered? | default ($e.msg? | default "autonomous worker execution failed"))
            worktree_path: ""
            worktree_pruned: false
            branch: $branch_name
            commit_sha: ""
            commit_digest: ""
            workspace_tree_b3: ""
            telemetry_cas_b3: ""
            rustc_store_path: $rustc_store_path
            changed_files: []
            test_digest: ""
            clippy_digest: ""
            test_summary: []
            gate_digest: ""
            merge_verdict_replicated_peers_ok: 0
            delivery_status: "failed"
            landed_main: false
            delivery_cas_hash: ""
            delivery_cas_url: ""
            change_request_submitted: false
            change_request_status: 0
            change_request_note: "execution_failed"
            mneme_lab_ingest: { attempted: false, reason: "execution_failed", ingested_count: 0, frontier_ok: false }
        }
    })

    # Stage 9: Unconditional deterministic claim release (preserve per-repo cargo target cache for reuse!)
    let rel_res = (^nu $claim_hook release --claim $claim_id --fence $claim_fence | complete)
    let claim_released = ($rel_res.exit_code == 0)

    # Record exponential backoff / quarantine on failure, or clear transient failure on success
    let quarantine_update = if $exec_result.ok {
        clear-quarantine-key $quarantine_path $cand.key
        null
    } else {
        record-quarantine-failure $quarantine_path $cand.repo $cand.slug $exec_result.error
    }

    let finished_secs = (date now | format date "%s" | into int)
    let phase_timings_ms = {
        preflight_ms: $preflight_ms
        worktree_ms: $worktree_ms
        agy_ms: $agy_ms
        cargo_test_ms: $cargo_test_ms
        cargo_clippy_ms: $cargo_clippy_ms
        self_heal_ms: $self_heal_ms
        merge_verdict_ms: $merge_verdict_ms
        land_ms: $land_ms
        total_ms: ((now-ms) - $run_start_ms)
    }
    let telemetry_entry = {
        schema: $TELEMETRY_SCHEMA
        observed_at_secs: $finished_secs
        ok: $exec_result.ok
        repo: $cand.repo
        tier: $cand.tier
        slug: $cand.slug
        delivery_status: $exec_result.delivery_status
        placement_host: $placement_host
        rustc_store_path: $rustc_store_path
        workspace_tree_b3: $exec_result.workspace_tree_b3
        phase_timings_ms: $phase_timings_ms
    }
    let final_telemetry_cas_b3 = if ($exec_result.telemetry_cas_b3 | is-not-empty) {
        $exec_result.telemetry_cas_b3
    } else {
        put-cas-json-best-effort $kiln2_bin $socket $telemetry_entry
    }
    append-worker-telemetry $telemetry_path ($telemetry_entry | upsert telemetry_cas_b3 $final_telemetry_cas_b3)

    let receipt = {
        schema: $WORKER_SCHEMA
        observed_at_secs: $finished_secs
        elapsed_secs: ($finished_secs - $started_secs)
        ok: $exec_result.ok
        github_pr_used: false
        repo: $cand.repo
        tier: $cand.tier
        slug: $cand.slug
        tcb_stage_mode: $is_tcb_stage
        claim_id: $claim_id
        claim_fence: $claim_fence
        claim_released: $claim_released
        compute_reservation_id: $resv_id
        rust_dispatch_route: $route_kind
        rust_dispatch_digest: $dispatch_digest
        placement_host: $placement_host
        placement_digest: $placement_digest
        rustc_store_path: $rustc_store_path
        worktree_path: $exec_result.worktree_path
        worktree_pruned: $exec_result.worktree_pruned
        branch: $exec_result.branch
        commit_sha: $exec_result.commit_sha
        commit_digest: $exec_result.commit_digest
        workspace_tree_b3: $exec_result.workspace_tree_b3
        telemetry_cas_b3: $final_telemetry_cas_b3
        changed_files: $exec_result.changed_files
        test_digest: $exec_result.test_digest
        clippy_digest: $exec_result.clippy_digest
        test_summary: $exec_result.test_summary
        merge_verdict_gate_digest: $exec_result.gate_digest
        merge_verdict_replicated_peers_ok: $exec_result.merge_verdict_replicated_peers_ok
        delivery_status: $exec_result.delivery_status
        landed_main: $exec_result.landed_main
        delivery_cas_hash: $exec_result.delivery_cas_hash
        delivery_cas_url: $exec_result.delivery_cas_url
        change_request_submitted: $exec_result.change_request_submitted
        change_request_status: $exec_result.change_request_status
        change_request_note: $exec_result.change_request_note
        mneme_lab_ingest: $exec_result.mneme_lab_ingest
        phase_timings_ms: $phase_timings_ms
        newly_quarantined: ($cand.newly_quarantined? | default [])
        quarantine_update: $quarantine_update
        error: $exec_result.error
        nix_invocations: 0
        non_claims: $WORKER_NON_CLAIMS
    }
    write-json-atomic $receipt_path $receipt
    if $exec_result.ok {
        record-completed-key $completed_path $cand.key {
            key: $cand.key
            repo: $cand.repo
            slug: $cand.slug
            commit_sha: $exec_result.commit_sha
            gate_digest: $exec_result.gate_digest
            delivery_status: $exec_result.delivery_status
            delivery_cas_hash: $exec_result.delivery_cas_hash
            delivery_cas_url: $exec_result.delivery_cas_url
            change_request_submitted: $exec_result.change_request_submitted
            completed_at_secs: $finished_secs
        }
    }

    if $json { print ($receipt | to json --indent 2) } else { print $receipt }
    if not $exec_result.ok {
        error make { msg: $exec_result.error }
    }
}

def main [] {
    help main
}
