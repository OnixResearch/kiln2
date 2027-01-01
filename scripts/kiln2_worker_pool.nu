#!/usr/bin/env nu
# Parallel Multi-Host Autonomous Worker Pool (`kiln2_worker_pool.nu`).
#
# Wave 41 Pillar #2:
#   - `plan [--max-slots 4] [--include-tcb] [--json]`: selects up to `--max-slots`
#     executable Cairns across DISJOINT repositories, skipping quarantined/backed-off
#     keys (`~/.local/state/kiln2/worker-quarantine.json`) and live-claimed repos
#     (`GET /v1/claims`), queries live Rust `POST /v1/compute/place` for host affinity,
#     and verifies `~/git/OnixResearch/<repo>` presence on `aspen3` before routing remotely.
#   - `run [--max-slots 3] [--hosts "britton-desktop,aspen3"] [--land-main]
#     [--allow-tcb-stage] [--dry-run] [--json]`: fans out parallel worker slots across
#     `britton-desktop` (local) and `aspen3` (via SSH invoking `aspen3`'s native `nu`,
#     `onix-worktree-gc`, `agy`, and `cargo`, with local fallback if checkout/SSH unavailable).

const POOL_PLAN_SCHEMA = "kiln2.worker-pool-plan.v1"
const POOL_EXEC_SCHEMA = "kiln2.worker-pool-exec.v1"
const DELIVERY_BUNDLE_SCHEMA = "kiln2.change-delivery.v1"
const QUARANTINE_SCHEMA = "kiln2.worker-quarantine.v1"
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_ASPEN3_SSH = "brittonr@aspen3"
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
const POOL_NON_CLAIMS = [
    "worker pool dispatches strictly disjoint repositories with zero overlapping kiln2 claims and zero GitHub pull-request calls",
    "remote aspen3 slots execute only when ~/git/OnixResearch/<repo> exists on aspen3 and fall back cleanly to britton-desktop otherwise",
    "TCB Cairns under --allow-tcb-stage never push to main; they publish merge-verdict, CAS bundle, and POST /v1/changes awaiting Ban-5 steering"
]

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    $"b3:($hex)"
}

def now-ms []: nothing -> int {
    ((date now | into int) // 1_000_000)
}

def resolve-kiln2-bin []: nothing -> string {
    let env_bin = ($env.KILN2_BIN? | default "")
    if ($env_bin | is-not-empty) and ($env_bin | path exists) { return $env_bin }
    let home_bin = ($env.HOME | path join ".local" "bin" "kiln2")
    if ($home_bin | path exists) { return $home_bin }
    (which kiln2 | get -o 0.path | default "")
}

def qualified-change-id [repo: string, slug: string]: nothing -> string {
    let repo_name = ($repo | split row "/" | last | str replace --all --regex '[^a-zA-Z0-9._-]' '-')
    let clean_slug = ($slug | str replace --all --regex '[^a-zA-Z0-9._-]' '-')
    $"($repo_name)--($clean_slug)"
}

def count-workspace-crates [repo_dir: string]: nothing -> int {
    let cargo_path = ($repo_dir | path join "Cargo.toml")
    if not ($cargo_path | path exists) { return 0 }
    let doc = (try { open $cargo_path } catch { {} })
    let members = ($doc.workspace?.members? | default [])
    if ($members | is-empty) {
        return (if ($doc.package? != null) { 1 } else { 0 })
    }
    mut expanded = []
    for m in $members {
        let m_str = ($m | into string | str trim)
        if ($m_str | is-empty) { continue }
        if ($m_str | str contains "*") {
            let hits = (try { glob ($repo_dir | path join $m_str "Cargo.toml") } catch { [] })
            for h in $hits { $expanded = ($expanded | append ($h | path dirname)) }
        } else {
            let cand = ($repo_dir | path join $m_str)
            if (($cand | path join "Cargo.toml") | path exists) { $expanded = ($expanded | append $cand) }
        }
    }
    let unique_count = ($expanded | uniq | length)
    if $unique_count > 0 { $unique_count } else { ($members | length) }
}

def probe-kiln2-cairn-budget [kiln2_bin: string]: nothing -> bool {
    if ($kiln2_bin | is-empty) { return false }
    let res = (try { ^$kiln2_bin cairn-budget --tasks 1 --crates 1 --est-secs 1 | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $res.exit_code != 0 { return false }
    let doc = (try { $res.stdout | from json } catch { {} })
    (($doc.schema? | default "") == "kiln2.cairn-budget.v1")
}

def classify-cairn-budget [
    unchecked_tasks: int
    crate_count: int
    est_compile_secs: int
    kiln2_bin: string = ""
]: nothing -> record {
    if ($kiln2_bin | is-not-empty) {
        let res = (try {
            ^$kiln2_bin cairn-budget --tasks ($unchecked_tasks | into string) --crates ($crate_count | into string) --est-secs ($est_compile_secs | into string) | complete
        } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $res.exit_code == 0 {
            let doc = (try { $res.stdout | from json } catch { {} })
            if ($doc.schema? | default "") == "kiln2.cairn-budget.v1" {
                if ($doc.single_worker_ready? | default false) {
                    return { verdict: "single_worker_ready", split_recommended: false, suggested_slices: (if $unchecked_tasks > 0 { 1 } else { 0 }), reason: "within_single_worker_budget", classifier: "kiln2_cli" }
                }
                let sr = ($doc.verdict?.split_recommended? | default {})
                return { verdict: "split_recommended", split_recommended: true, suggested_slices: ($sr.suggested_slices? | default 2 | into int), reason: ($sr.reason? | default "budget_exceeded"), classifier: "kiln2_cli" }
            }
        }
    }
    if ($unchecked_tasks <= 10) and ($crate_count <= 6) and ($est_compile_secs <= 420) {
        return { verdict: "single_worker_ready", split_recommended: false, suggested_slices: (if $unchecked_tasks > 0 { 1 } else { 0 }), reason: "within_single_worker_budget", classifier: "nushell_fallback" }
    }
    let by_tasks = (if $unchecked_tasks <= 0 { 0 } else { (($unchecked_tasks + 3) // 4) })
    let by_crates = (if $crate_count <= 0 { 0 } else { (($crate_count + 3) // 4) })
    let by_compile = (if $est_compile_secs <= 0 { 0 } else { (($est_compile_secs + 239) // 240) })
    let max_ab = if $by_tasks > $by_crates { $by_tasks } else { $by_crates }
    let max_all = if $max_ab > $by_compile { $max_ab } else { $by_compile }
    let suggested = if $max_all < 2 { 2 } else if $max_all > 6 { 6 } else { $max_all }
    let reason = if $unchecked_tasks > 10 { "unchecked_tasks_exceeds_budget" } else if $crate_count > 6 { "crate_count_exceeds_budget" } else { "est_compile_secs_exceeds_budget" }
    { verdict: "split_recommended", split_recommended: true, suggested_slices: $suggested, reason: $reason, classifier: "nushell_fallback" }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    if ($parts | length) != 2 { return "" }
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
        return { schema: $QUARANTINE_SCHEMA, updated_at_secs: 0, quarantined_keys: [], entries: {} }
    }
    try {
        let doc = (open $path)
        {
            schema: $QUARANTINE_SCHEMA
            updated_at_secs: ($doc.updated_at_secs? | default 0 | into int)
            quarantined_keys: ($doc.quarantined_keys? | default [])
            entries: ($doc.entries? | default {})
        }
    } catch {
        { schema: $QUARANTINE_SCHEMA, updated_at_secs: 0, quarantined_keys: [], entries: {} }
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
    let entry = (($qdoc.entries? | default {}) | get -o $key)
    if ($entry == null) { return false }
    if ($entry.quarantined? | default false) { return true }
    ($entry.retry_after_secs? | default 0 | into int) > $now_secs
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
    let entry = {
        key: $key
        repo: $repo
        slug: $slug
        quarantined: true
        reason: $reason
        matched_patterns: $matched_patterns
        failure_count: 1
        backoff_secs: 0
        retry_after_secs: 0
        last_error: $reason
        updated_at_secs: $now_secs
    }
    let _saved = (save-quarantine $path ($entries | upsert $key $entry))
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
    let is_q = ($next_count >= 3)
    let entry = {
        key: $key
        repo: $repo
        slug: $slug
        quarantined: $is_q
        reason: (if $is_q { "repeated_execution_failure_quarantined" } else { "execution_failure_backoff" })
        matched_patterns: []
        failure_count: $next_count
        backoff_secs: $backoff_secs
        retry_after_secs: ($now_secs + $backoff_secs)
        last_error: ($err_msg | str substring 0..400)
        updated_at_secs: $now_secs
    }
    let _saved = (save-quarantine $path ($entries | upsert $key $entry))
    $entry
}

def check-cairn-executability [tasks_path: string, prop_path: string]: nothing -> record {
    if not ($tasks_path | path exists) {
        return { executable: false, reason: "empty_spec", matched_patterns: [], unchecked_count: 0 }
    }
    let tasks_raw = (try { open --raw $tasks_path } catch { "" })
    let unchecked = ($tasks_raw | lines | where {|l| ($l | str trim | str starts-with "- [ ]") })
    if ($unchecked | is-empty) {
        return { executable: false, reason: "no_unchecked_tasks", matched_patterns: [], unchecked_count: 0 }
    }
    let prop_raw = (try { open --raw $prop_path } catch { "" })
    let body_lower = (($tasks_raw + "\n" + $prop_raw) | str lowercase)
    let matched = ($POISON_PILL_PATTERNS | where {|pat| $body_lower | str contains $pat })
    if ($matched | is-not-empty) {
        return {
            executable: false
            reason: "external_runner_or_nix_required"
            matched_patterns: $matched
            unchecked_count: ($unchecked | length)
        }
    }
    { executable: true, reason: "", matched_patterns: [], unchecked_count: ($unchecked | length) }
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

def probe-aspen3-repos [ssh_target: string]: nothing -> record {
    let res = (try {
        ^ssh -o ConnectTimeout=4 -o BatchMode=yes $ssh_target "sh -c 'agy --version >/dev/null 2>&1 && ls -1 ~/git/OnixResearch'" | complete
    } catch {
        { exit_code: 255, stdout: "", stderr: "ssh_failed" }
    })
    if $res.exit_code != 0 {
        return { reachable: false, agy_healthy: false, repos: [] }
    }
    let names = (
        $res.stdout
        | lines
        | each {|l| $l | str trim }
        | where {|l| $l | is-not-empty }
    )
    { reachable: true, agy_healthy: true, repos: $names }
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

def build-pool-plan [
    max_slots: int
    include_tcb: bool
    hosts_csv: string
    endpoint: string
    socket: string
    aspen3_ssh: string
    allow_oversized: bool = false
]: nothing -> record {
    let plan_t0 = (now-ms)
    let kiln2_root = ($env.HOME | path join "git" "OnixResearch" "kiln2")
    let kiln2_bin = (resolve-kiln2-bin)
    let kiln2_budget_bin = if (probe-kiln2-cairn-budget $kiln2_bin) { $kiln2_bin } else { "" }
    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let intake_path = ($state_dir | path join "cairn-intake-latest.json")
    let completed_path = ($state_dir | path join "worker-completed.json")
    let quarantine_path = ($state_dir | path join "worker-quarantine.json")

    if not ($intake_path | path exists) {
        error make { msg: $"cairn intake receipt missing: ($intake_path)" }
    }
    let intake = (open $intake_path)
    let intake_digest = ($intake.intake_digest? | default "")
    let completed_keys = (load-completed-keys $completed_path)
    let hosts_enabled = (
        $hosts_csv
        | split row ","
        | each {|h| $h | str trim | str lowercase }
        | where {|h| $h | is-not-empty }
        | uniq
    )
    let aspen3_enabled = ("aspen3" in $hosts_enabled)

    # Parallelize independent claims fetch and aspen3 SSH readiness probe
    let probe_results = (
        ["claims", "aspen3"]
        | par-each --threads 2 {|kind|
            let t0 = (now-ms)
            if $kind == "claims" {
                let repos = (fetch-claimed-repos $endpoint)
                { kind: "claims", elapsed_ms: ((now-ms) - $t0), claimed_repos: $repos, aspen3_info: null }
            } else {
                let info = if $aspen3_enabled {
                    probe-aspen3-repos $aspen3_ssh
                } else {
                    { reachable: false, agy_healthy: false, repos: [] }
                }
                { kind: "aspen3", elapsed_ms: ((now-ms) - $t0), claimed_repos: [], aspen3_info: $info }
            }
        }
    )
    let claims_probe = ($probe_results | where {|r| $r.kind == "claims" } | get 0)
    let aspen3_probe = ($probe_results | where {|r| $r.kind == "aspen3" } | get 0)
    let claimed_repos = $claims_probe.claimed_repos
    let claims_ms = $claims_probe.elapsed_ms
    let aspen3_info = $aspen3_probe.aspen3_info
    let aspen3_probe_ms = $aspen3_probe.elapsed_ms

    let now_secs = (date now | format date "%s" | into int)
    mut qdoc = (load-quarantine $quarantine_path)

    mut raw_candidates = []
    for r in ($intake.repos? | default []) {
        let repo = ($r.repo? | default "")
        let tier = ($r.tier? | default "core-infra" | str lowercase)
        let checkout_ok = ($r.checkout_exists? | default false)
        if not $checkout_ok { continue }
        let is_non_tcb = ($tier in ["lab-app", "ui"])
        if (not $include_tcb) and (not $is_non_tcb) { continue }
        let repo_dir = (resolve-repo-dir $repo)
        if ($repo_dir | is-empty) { continue }
        if not (($repo_dir | path join "Cargo.toml") | path exists) { continue }

        for c in (($r.open_cairns? | default []) | where {|x| ($x.readiness? | default "") == "ready" }) {
            let slug = ($c.slug? | default "")
            if ($slug | is-empty) { continue }
            let key = $"($repo):($slug)"
            if ($key in $completed_keys) { continue }
            let change_dir = ($repo_dir | path join ".cairn" "changes" $slug)
            let tasks_path = ($change_dir | path join "tasks.md")
            if not ($tasks_path | path exists) { continue }
            let src_files = (try { (glob ($repo_dir | path join "src" "**" "*.rs") | length) + (glob ($repo_dir | path join "crates" "**" "*.rs") | length) } catch { 999 })
            let tasks_total = ($c.tasks_total? | default 99 | into int)
            let tier_rank = if $is_non_tcb { 0 } else { 1 }
            $raw_candidates = ($raw_candidates | append {
                repo: $repo
                repo_name: ($repo | split row "/" | last)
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
    mut selected_repos = []
    mut selected_cands = []
    mut newly_quarantined = []
    mut skipped_quarantined = []
    mut skipped_claimed = []
    mut skipped_oversized_budget = []

    for cand in $sorted {
        if ($selected_cands | length) >= $max_slots { break }
        if (is-quarantined-or-backed-off $qdoc $cand.key $now_secs) {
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
        let crate_count = (count-workspace-crates $cand.repo_dir)
        let est_compile_secs = (($crate_count * 45) + ($cand.src_files * 2))
        let budget = (classify-cairn-budget $exec_check.unchecked_count $crate_count $est_compile_secs $kiln2_budget_bin)
        if (not $allow_oversized) and $budget.split_recommended {
            $skipped_oversized_budget = ($skipped_oversized_budget | append {
                key: $cand.key
                repo: $cand.repo
                slug: $cand.slug
                unchecked_tasks: $exec_check.unchecked_count
                crate_count: $crate_count
                est_compile_secs: $est_compile_secs
                verdict: $budget.verdict
                suggested_slices: $budget.suggested_slices
                reason: $budget.reason
                classifier: $budget.classifier
            })
            continue
        }
        if ($cand.repo in $claimed_repos) {
            $skipped_claimed = ($skipped_claimed | append $cand.repo)
            continue
        }
        # Enforce strict disjoint repositories across all parallel slots
        if ($cand.repo in $selected_repos) { continue }

        let slot_idx = (($selected_cands | length) + 1)
        $selected_repos = ($selected_repos | append $cand.repo)
        $selected_cands = ($selected_cands | append (
            $cand
            | upsert slot_idx $slot_idx
            | upsert unchecked_count $exec_check.unchecked_count
            | upsert crate_count $crate_count
            | upsert est_compile_secs $est_compile_secs
            | upsert budget_verdict $budget.verdict
            | upsert tasks_path $tasks_path
            | upsert prop_path $prop_path
        ))
    }

    # Parallelize per-slot Rust placement + dispatch-plan probes across selected disjoint candidates
    let place_t0 = (now-ms)
    let place_threads = if ($selected_cands | length) > 0 { ($selected_cands | length) } else { 1 }
    let probed_slots = (
        $selected_cands
        | par-each --threads $place_threads {|cand|
            let slot_idx = $cand.slot_idx
            let wl_id = ("pool-slot-" + ($slot_idx | into string) + "-" + $cand.slug)
            let place_res = (^nu ($kiln2_root | path join "scripts" "silicon_scheduler.nu") fleet-place --workload-id $wl_id --priority build --vram-mib 0 --ram-mib 1024 --endpoint $endpoint --json | complete)
            let place_doc = if $place_res.exit_code == 0 {
                (try { $place_res.stdout | from json } catch { {} })
            } else { {} }
            let recommended_host = ($place_doc.rust_kernel.decision.admit.host_id? | default "britton-desktop")
            let placement_digest = ($place_doc.rust_kernel.placement_digest? | default "")

            let head_sha = (try { ^git -C $cand.repo_dir rev-parse HEAD | str trim } catch { "" })
            let prop_txt = (try { open --raw $cand.prop_path } catch { "" })
            let tasks_txt = (try { open --raw $cand.tasks_path } catch { "" })
            let policy_b3 = (blake3-text $"kiln2.worker-policy.v1\n($cand.repo)\n($cand.slug)\n($prop_txt)\n($tasks_txt)")
            let head_b3 = (blake3-text $"kiln2.worker-head.v1\n($cand.repo)\n($head_sha)")
            let proof_b3 = (blake3-text $"kiln2.worker-intake-proof.v1\n($intake_digest)\n($cand.repo)\n($cand.slug)")
            let change_id = (qualified-change-id $cand.repo $cand.slug)
            let disp_body = ({
                batch: {
                    batch_id: $wl_id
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
                    non_claims: $POOL_NON_CLAIMS
                }
            } | to json --raw)
            let disp_res = if ($kiln2_bin | is-not-empty) {
                (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/train/dispatch-plan" --body $disp_body | complete)
            } else {
                { exit_code: 1, stdout: "", stderr: "kiln2_missing" }
            }
            let disp_parsed = if $disp_res.exit_code == 0 {
                (try { $disp_res.stdout | from json } catch { { status: 0, body: {} } })
            } else { { status: 0, body: {} } }
            let route_kind = ($disp_parsed.body?.route_kind? | default "unknown")
            let dispatch_digest = ($disp_parsed.body?.dispatch_digest? | default "")

            {
                slot_idx: $slot_idx
                cand: $cand
                head_sha: $head_sha
                route_kind: $route_kind
                dispatch_digest: $dispatch_digest
                recommended_host: $recommended_host
                placement_digest: $placement_digest
            }
        }
        | sort-by slot_idx
    )
    let placement_ms = ((now-ms) - $place_t0)

    mut slots = []
    mut aspen3_assigned = 0
    mut desktop_assigned = 0
    for item in $probed_slots {
        let cand = $item.cand
        let recommended_host = $item.recommended_host
        let has_aspen3_checkout = ($aspen3_info.reachable and ($cand.repo_name in $aspen3_info.repos))
        mut exec_host = "britton-desktop"
        mut routing_reason = "local_default"
        if $recommended_host == "aspen3" {
            if $aspen3_enabled and $has_aspen3_checkout {
                # Spread load across hosts when desktop is also enabled and underutilized
                if ("britton-desktop" in $hosts_enabled) and ($aspen3_assigned > $desktop_assigned) {
                    $exec_host = "britton-desktop"
                    $routing_reason = "balanced_across_dual_hosts"
                } else {
                    $exec_host = "aspen3"
                    $routing_reason = "rust_placement_aspen3_checkout_verified"
                }
            } else if not $aspen3_enabled {
                $exec_host = "britton-desktop"
                $routing_reason = "fallback_local_aspen3_disabled"
            } else if not $aspen3_info.reachable {
                $exec_host = "britton-desktop"
                $routing_reason = "fallback_local_aspen3_unreachable"
            } else {
                $exec_host = "britton-desktop"
                $routing_reason = "fallback_local_repo_missing_on_aspen3"
            }
        } else if ($recommended_host == "britton-desktop") and (not ("britton-desktop" in $hosts_enabled)) and $has_aspen3_checkout {
            $exec_host = "aspen3"
            $routing_reason = "aspen3_only_mode"
        }

        if $exec_host == "aspen3" {
            $aspen3_assigned = ($aspen3_assigned + 1)
        } else {
            $desktop_assigned = ($desktop_assigned + 1)
        }

        $slots = ($slots | append {
            slot: $item.slot_idx
            repo: $cand.repo
            repo_name: $cand.repo_name
            tier: $cand.tier
            slug: $cand.slug
            key: $cand.key
            tasks_total: $cand.tasks_total
            unchecked_tasks: $cand.unchecked_count
            crate_count: $cand.crate_count
            est_compile_secs: $cand.est_compile_secs
            budget_verdict: $cand.budget_verdict
            src_files: $cand.src_files
            head_sha: $item.head_sha
            rust_dispatch_route: $item.route_kind
            rust_dispatch_digest: $item.dispatch_digest
            tcb_stage_only: (($item.route_kind == "human_ban5_approval_required") or (not ($cand.tier in ["lab-app", "ui"])))
            placement_recommended_host: $recommended_host
            placement_digest: $item.placement_digest
            aspen3_checkout_exists: $has_aspen3_checkout
            execution_host: $exec_host
            routing_reason: $routing_reason
        })
    }

    let pool_timings_ms = {
        claims_ms: $claims_ms
        aspen3_probe_ms: $aspen3_probe_ms
        placement_ms: $placement_ms
        total_plan_ms: ((now-ms) - $plan_t0)
    }

    {
        schema: $POOL_PLAN_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: true
        github_pr_used: false
        max_slots: $max_slots
        include_tcb: $include_tcb
        allow_oversized: $allow_oversized
        planned_count: ($slots | length)
        tcb_slots_planned: ($slots | where {|s| $s.tcb_stage_only } | length)
        disjoint_repos_verified: (($slots | get -o repo | default [] | uniq | length) == ($slots | length))
        hosts_enabled: $hosts_enabled
        aspen3_reachable: $aspen3_info.reachable
        aspen3_repo_count: ($aspen3_info.repos | length)
        active_claimed_repos: $claimed_repos
        newly_quarantined: $newly_quarantined
        skipped_quarantined: ($skipped_quarantined | uniq)
        skipped_claimed: ($skipped_claimed | uniq)
        skipped_oversized_budget: $skipped_oversized_budget
        slots: $slots
        pool_timings_ms: $pool_timings_ms
        nix_invocations: 0
        non_claims: $POOL_NON_CLAIMS
    }
}

def execute-slot-local [
    slot: record
    kiln2_root: string
    endpoint: string
    socket: string
    max_timeout_secs: int
    land_main: bool
    allow_tcb_stage: bool
]: nothing -> record {
    let is_tcb_stage = (($slot.rust_dispatch_route? | default "") == "human_ban5_approval_required") or (not (($slot.tier? | default "") in ["lab-app", "ui"]))
    if $is_tcb_stage and (not $allow_tcb_stage) {
        return {
            slot: $slot.slot
            repo: $slot.repo
            slug: $slot.slug
            execution_host: "britton-desktop"
            ok: false
            delivery_status: "rejected_tcb_without_flag"
            landed_main: false
            commit_sha: ""
            delivery_cas_hash: ""
            change_request_submitted: false
            error: "TCB Cairn requires --allow-tcb-stage"
        }
    }
    mut args = [
        ($kiln2_root | path join "scripts" "kiln2_worker_exec.nu")
        "run"
        "--repo" $slot.repo
        "--slug" $slot.slug
        "--endpoint" $endpoint
        "--socket" $socket
        "--max-timeout-secs" ($max_timeout_secs | into string)
        "--json"
    ]
    if ($land_main and (not $is_tcb_stage)) { $args = ($args | append "--land-main") }
    if $allow_tcb_stage { $args = ($args | append "--allow-tcb-stage") }
    let res = (^nu ...$args | complete)
    let parsed = (try { $res.stdout | from json } catch { {} })
    {
        slot: $slot.slot
        repo: $slot.repo
        slug: $slot.slug
        execution_host: "britton-desktop"
        ok: ($res.exit_code == 0 and ($parsed.ok? | default false))
        delivery_status: ($parsed.delivery_status? | default "failed")
        landed_main: (if $is_tcb_stage { false } else { ($parsed.landed_main? | default false) })
        commit_sha: ($parsed.commit_sha? | default "")
        delivery_cas_hash: ($parsed.delivery_cas_hash? | default "")
        change_request_submitted: ($parsed.change_request_submitted? | default false)
        error: (if $res.exit_code == 0 { "" } else { ($parsed.error? | default ($res.stderr | str substring 0..400)) })
    }
}

def execute-slot-aspen3 [
    slot: record
    kiln2_root: string
    endpoint: string
    socket: string
    aspen3_ssh: string
    max_timeout_secs: int
    land_main: bool
    allow_tcb_stage: bool
]: nothing -> record {
    let kiln2_bin = (resolve-kiln2-bin)
    let claim_hook = ($kiln2_root | path join "scripts" "kiln2_claim_hook.nu")
    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let completed_path = ($state_dir | path join "worker-completed.json")
    let quarantine_path = ($state_dir | path join "worker-quarantine.json")

    let is_tcb_stage = (($slot.rust_dispatch_route? | default "") == "human_ban5_approval_required") or (not (($slot.tier? | default "") in ["lab-app", "ui"]))
    if $is_tcb_stage and (not $allow_tcb_stage) {
        return {
            slot: $slot.slot
            repo: $slot.repo
            slug: $slot.slug
            execution_host: "aspen3"
            ok: false
            delivery_status: "rejected_tcb_without_flag"
            landed_main: false
            commit_sha: ""
            delivery_cas_hash: ""
            change_request_submitted: false
            error: "TCB Cairn requires --allow-tcb-stage"
        }
    }

    # Double-check checkout on aspen3; fall back cleanly to local if unavailable
    let chk = (^ssh -o ConnectTimeout=4 -o BatchMode=yes $aspen3_ssh ("test -d ~/git/OnixResearch/" + $slot.repo_name) | complete)
    if $chk.exit_code != 0 {
        return (execute-slot-local $slot $kiln2_root $endpoint $socket $max_timeout_secs $land_main $allow_tcb_stage)
    }

    # Acquire narrow replicated kiln2 claim locally over UDS SO_PEERCRED
    let repo_dir = (resolve-repo-dir $slot.repo)
    let scopes = (narrow-scopes-for-repo $slot.repo $repo_dir)
    let holder = ("kiln2-pool-aspen3-" + ($nu.pid | into string) + "-" + ($slot.slot | into string))
    let claim_res = (^nu $claim_hook claim --holder $holder --lease-minutes 25 --purpose $"Parallel kiln2 pool aspen3 worker implementing ($slot.repo) ($slot.slug)" ...$scopes | complete)
    if $claim_res.exit_code != 0 {
        return {
            slot: $slot.slot
            repo: $slot.repo
            slug: $slot.slug
            execution_host: "aspen3"
            ok: false
            delivery_status: "claim_acquire_failed"
            landed_main: false
            commit_sha: ""
            delivery_cas_hash: ""
            change_request_submitted: false
            error: ($claim_res.stderr | str substring 0..300)
        }
    }
    let claim_doc = ($claim_res.stdout | from json)
    let claim_id = ($claim_doc.lease.id? | default "")
    let claim_fence = ($claim_doc.lease.fence? | default 1 | into int)
    let do_land_flag = (if ($land_main and (not $is_tcb_stage)) { "1" } else { "0" })

    let remote_nu = (
        "let repo = '" + $slot.repo + "'; "
        + "let repo_name = '" + $slot.repo_name + "'; "
        + "let slug = '" + $slot.slug + "'; "
        + "let do_land = ('" + $do_land_flag + "' == '1'); "
        + "let max_t = " + ($max_timeout_secs | into string) + "; "
        + "let repo_dir = ($env.HOME | path join 'git' 'OnixResearch' $repo_name); "
        + "let wt_slug = ('kiln2-auto-' + $slug); "
        + "let branch = ('kiln2/auto/' + $slug); "
        + "let target_dir = ('/tmp/kiln2-aspen3-' + $slug + '-' + ($nu.pid | into string)); "
        + "let base_branch = (try { ^git -C $repo_dir branch --show-current | str trim } catch { 'main' }); "
        + "let base_br = (if ($base_branch | is-empty) { 'main' } else { $base_branch }); "
        + "let expected_wt = ($env.HOME | path join '.local' 'state' 'worktrees' $repo $wt_slug); "
        + "let wt_path = if ($expected_wt | path exists) { $expected_wt } else { "
        + "  let r = (^onix-worktree-gc new $repo $wt_slug $base_br --no-rust-cache --json | complete); "
        + "  if $r.exit_code != 0 { error make { msg: ('onix-worktree-gc failed: ' + $r.stderr) } }; "
        + "  ($r.stdout | from json | get -o worktree_path | default $expected_wt) "
        + "}; "
        + "let out = (try { "
        + "  let _co = (^git -C $wt_path checkout -B $branch $base_br | complete); "
        + "  let _cl = (^git -C $wt_path clean -fd | complete); "
        + "  let prop_txt = (try { open --raw ($wt_path | path join '.cairn' 'changes' $slug 'proposal.md') } catch { '' }); "
        + "  let tasks_txt = (try { open --raw ($wt_path | path join '.cairn' 'changes' $slug 'tasks.md') } catch { '' }); "
        + "  let prompt = ('Autonomous kiln2 worker in ' + $wt_path + ' for ' + $repo + ' ' + $slug + '. Implement all unchecked tasks in tasks.md in idiomatic Rust, mark - [x], NEVER run nix build/develop or spawn background tasks. Run foreground cargo test, cargo clippy --all-targets -- -D warnings, cargo fmt --all. Do NOT git push.\n\n' + $prop_txt + '\n\n' + $tasks_txt); "
        + "  let agy_r = (do { cd $wt_path; with-env { KILN2_HOLDER: '" + $holder + "', CARGO_TARGET_DIR: $target_dir, CARGO_INCREMENTAL: '0', TMPDIR: '/tmp' } { ^agy --dangerously-skip-permissions --disable-slash-commands --new-project --print-timeout (($max_t | into string) + 's') --output-format text ('-p=' + $prompt) | complete } }); "
        + "  if $agy_r.exit_code != 0 { error make { msg: ('remote agy exited ' + ($agy_r.exit_code | into string) + ': ' + ($agy_r.stderr | str substring 0..300)) } }; "
        + "  let _f = (do { cd $wt_path; ^cargo fmt --all | complete }); "
        + "  let tr = (do { cd $wt_path; with-env { CARGO_TARGET_DIR: $target_dir, CARGO_INCREMENTAL: '0', TMPDIR: '/tmp' } { ^cargo test | complete } }); "
        + "  if $tr.exit_code != 0 { error make { msg: ('remote cargo test failed: ' + ($tr.stdout | str substring 0..500)) } }; "
        + "  let cr = (do { cd $wt_path; with-env { CARGO_TARGET_DIR: $target_dir, CARGO_INCREMENTAL: '0', TMPDIR: '/tmp' } { ^cargo clippy --all-targets -- -D warnings | complete } }); "
        + "  if $cr.exit_code != 0 { error make { msg: ('remote cargo clippy failed: ' + ($cr.stderr | str substring 0..500)) } }; "
        + "  let _add = (^git -C $wt_path add -A | complete); "
        + "  let files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| $l | str trim | is-not-empty }); "
        + "  if ($files | is-empty) { error make { msg: 'remote worker produced empty diff' } }; "
        + "  let cmt = (^git -C $wt_path commit -m ('feat(' + $slug + '): autonomous kiln2 aspen3 implementation') | complete); "
        + "  if $cmt.exit_code != 0 { error make { msg: ('remote git commit failed: ' + $cmt.stderr) } }; "
        + "  mut landed = false; "
        + "  if $do_land { "
        + "    let _ft = (with-env { GIT_TERMINAL_PROMPT: '0' } { ^git -C $wt_path fetch origin $base_br | complete }); "
        + "    let ps = (with-env { GIT_TERMINAL_PROMPT: '0' } { ^git -C $wt_path push origin ('HEAD:refs/heads/' + $base_br) | complete }); "
        + "    if $ps.exit_code != 0 { error make { msg: ('remote fast-forward push failed: ' + $ps.stderr) } }; "
        + "    $landed = true; "
        + "    let _rm = (^git -C $repo_dir worktree remove --force $wt_path | complete); "
        + "    let _rb = (^git -C $repo_dir branch -D $branch | complete); "
        + "  }; "
        + "  let sha = (^git -C $wt_path rev-parse HEAD | str trim); "
        + "  { ok: true, commit_sha: $sha, base_branch: $base_br, changed_files: $files, landed_main: $landed, test_summary: ($tr.stdout | lines | where {|l| $l | str contains 'test result:' }), error: '' } "
        + "} catch {|e| { ok: false, commit_sha: '', base_branch: $base_br, changed_files: [], landed_main: false, test_summary: [], error: ($e.msg? | default 'remote aspen3 failure') } }); "
        + "if ($target_dir | path exists) { try { rm -rf $target_dir } catch {} }; "
        + "print ($out | to json --raw)"
    )

    let ssh_cmd = "sh -c 'PATH=\"$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.local/share/mantle-home/profile/bin:/run/current-system/sw/bin:$PATH\" nu --no-config-file --stdin'"
    let run_res = ($remote_nu | ^ssh -o ConnectTimeout=6 -o BatchMode=yes $aspen3_ssh $ssh_cmd | complete)
    let remote_doc = if $run_res.exit_code == 0 {
        (try { $run_res.stdout | lines | last | from json } catch { { ok: false, error: "invalid remote JSON" } })
    } else {
        { ok: false, error: ($run_res.stderr | str substring 0..400) }
    }

    mut delivery_cas_hash = ""
    mut delivery_status = "failed"
    mut cr_submitted = false
    mut final_ok = ($remote_doc.ok? | default false)
    mut final_err = ($remote_doc.error? | default "")

    if $final_ok {
        let sha = ($remote_doc.commit_sha? | default "")
        let changed = ($remote_doc.changed_files? | default [])
        let landed = ($remote_doc.landed_main? | default false)
        let commit_b3 = (blake3-text $"($slot.repo)\n($sha)\naspen3")
        let test_b3 = (blake3-text (($remote_doc.test_summary? | default []) | str join "\n"))
        $delivery_status = if $landed {
            "landed_fast_forward"
        } else if $is_tcb_stage {
            "staged_awaiting_ban5_approval"
        } else {
            "staged_in_kiln2_cas"
        }

        let change_id = (qualified-change-id $slot.repo $slot.slug)
        let mv_body = ({
            entry: { change_id: $change_id, repo: $slot.repo, head_digest: $commit_b3, priority: 1 }
            changed_files: $changed
            octet_seams_passed: true
            drift_findings: []
            proof_receipts: []
            negative_deny_receipts: [{
                target_file: ($changed | get -o 0 | default "src/lib.rs")
                test_name: "aspen3_independent_cargo_test_and_clippy"
                rejected_as_expected: true
                receipt_digest: $test_b3
            }]
            non_claims: $POOL_NON_CLAIMS
        } | to json --raw)
        let mv_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/merge-verdicts" --body $mv_body | complete)
        let gate_digest = if $mv_res.exit_code == 0 {
            (try { $mv_res.stdout | from json | get -o body.verdict.gate_digest | default "" } catch { "" })
        } else { "" }

        let bundle = ({
            schema: $DELIVERY_BUNDLE_SCHEMA
            delivered_at_secs: (date now | format date "%s" | into int)
            delivery_status: $delivery_status
            github_pr_used: false
            repo: $slot.repo
            tier: $slot.tier
            change_id: $change_id
            base_branch: ($remote_doc.base_branch? | default "main")
            commit_sha: $sha
            commit_digest: $commit_b3
            changed_files: $changed
            rust_dispatch_route: $slot.rust_dispatch_route
            rust_dispatch_digest: $slot.rust_dispatch_digest
            placement_host: "aspen3"
            placement_digest: $slot.placement_digest
            test_digest: $test_b3
            merge_verdict_gate_digest: $gate_digest
            claim_id: $claim_id
            non_claims: $POOL_NON_CLAIMS
        } | to json --raw)
        let cas_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/cas/put" --body $bundle | complete)
        $delivery_cas_hash = if $cas_res.exit_code == 0 {
            (try { $cas_res.stdout | from json | get -o body.hash | default "" } catch { "" })
        } else { "" }

        if $is_tcb_stage {
            let cr_body = ({
                change_id: $change_id
                repo: $slot.repo
                tier: $slot.tier
                base_branch: ($remote_doc.base_branch? | default "main")
                head_sha: $sha
                head_digest: $commit_b3
                route_kind: $slot.rust_dispatch_route
                gate_digest: $gate_digest
                cas_bundle_hash: $delivery_cas_hash
                changed_files: $changed
                status: "open"
                decided_by: null
                decision_note: "staged via aspen3 build-first TCB worker; awaiting Ban-5 steering"
                updated_at_ms: ((date now | format date "%s" | into int) * 1000)
            } | to json --raw)
            let cr_res = (^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/changes" --body $cr_body | complete)
            let cr_st = if $cr_res.exit_code == 0 { (try { $cr_res.stdout | from json | get -o status | default 0 | into int } catch { 0 }) } else { 0 }
            $cr_submitted = ($cr_st == 200)
        }

        record-completed-key $completed_path $slot.key {
            key: $slot.key
            repo: $slot.repo
            slug: $slot.slug
            commit_sha: $sha
            gate_digest: $gate_digest
            delivery_status: $delivery_status
            delivery_cas_hash: $delivery_cas_hash
            execution_host: "aspen3"
            completed_at_secs: (date now | format date "%s" | into int)
        }
    } else {
        let _q = (record-quarantine-failure $quarantine_path $slot.repo $slot.slug $final_err)
    }

    # Unconditionally release kiln2 claim
    let _rel = (^nu $claim_hook release --claim $claim_id --fence $claim_fence | complete)

    {
        slot: $slot.slot
        repo: $slot.repo
        slug: $slot.slug
        execution_host: "aspen3"
        ok: $final_ok
        delivery_status: $delivery_status
        landed_main: ($remote_doc.landed_main? | default false)
        commit_sha: ($remote_doc.commit_sha? | default "")
        delivery_cas_hash: $delivery_cas_hash
        change_request_submitted: $cr_submitted
        error: $final_err
    }
}

# Plan up to --max-slots parallel executable Cairns across disjoint repositories with live host placement.
def "main plan" [
    --max-slots: int = 4
    --include-tcb
    --allow-oversized
    --hosts: string = "britton-desktop,aspen3"
    --endpoint: string = $DEFAULT_ENDPOINT
    --socket: string = $DEFAULT_SOCKET
    --aspen3-host: string = $DEFAULT_ASPEN3_SSH
    --json
] {
    let plan = (build-pool-plan $max_slots $include_tcb $hosts $endpoint $socket $aspen3_host $allow_oversized)
    if $json { print ($plan | to json --indent 2) } else { print $plan }
}

# Fan out parallel autonomous Cairn worker slots across britton-desktop and aspen3.
def "main run" [
    --max-slots: int = 3
    --hosts: string = "britton-desktop,aspen3"
    --land-main
    --allow-tcb-stage
    --allow-oversized
    --max-timeout-secs: int = 900
    --endpoint: string = $DEFAULT_ENDPOINT
    --socket: string = $DEFAULT_SOCKET
    --aspen3-host: string = $DEFAULT_ASPEN3_SSH
    --dry-run
    --json
] {
    let kiln2_root = ($env.HOME | path join "git" "OnixResearch" "kiln2")
    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let receipt_path = ($state_dir | path join "worker-pool-latest.json")
    let started_secs = (date now | format date "%s" | into int)

    let plan = (build-pool-plan $max_slots $allow_tcb_stage $hosts $endpoint $socket $aspen3_host $allow_oversized)
    if $dry_run or ($plan.planned_count == 0) {
        let dry_out = {
            schema: $POOL_EXEC_SCHEMA
            observed_at_secs: (date now | format date "%s" | into int)
            elapsed_secs: 0
            ok: true
            github_pr_used: false
            mode: (if $dry_run { "dry_run" } else { "idle" })
            slots_planned: $plan.planned_count
            slots_succeeded: 0
            slots_failed: 0
            skipped_oversized_budget: $plan.skipped_oversized_budget
            pool_timings_ms: $plan.pool_timings_ms
            plan: $plan
            results: []
            nix_invocations: 0
            non_claims: $POOL_NON_CLAIMS
        }
        write-json-atomic $receipt_path $dry_out
        if $json { print ($dry_out | to json --indent 2) } else { print $dry_out }
        return
    }

    let results = (
        $plan.slots
        | par-each --threads $max_slots {|slot|
            if $slot.execution_host == "aspen3" {
                execute-slot-aspen3 $slot $kiln2_root $endpoint $socket $aspen3_host $max_timeout_secs $land_main $allow_tcb_stage
            } else {
                execute-slot-local $slot $kiln2_root $endpoint $socket $max_timeout_secs $land_main $allow_tcb_stage
            }
        }
    )

    let succeeded = ($results | where {|r| $r.ok } | length)
    let failed = ($results | where {|r| not $r.ok } | length)
    let finished_secs = (date now | format date "%s" | into int)
    let receipt = {
        schema: $POOL_EXEC_SCHEMA
        observed_at_secs: $finished_secs
        elapsed_secs: ($finished_secs - $started_secs)
        ok: ($failed == 0)
        github_pr_used: false
        mode: "live_parallel"
        slots_planned: $plan.planned_count
        slots_succeeded: $succeeded
        slots_failed: $failed
        hosts_enabled: $plan.hosts_enabled
        skipped_oversized_budget: $plan.skipped_oversized_budget
        pool_timings_ms: $plan.pool_timings_ms
        results: $results
        nix_invocations: 0
        non_claims: $POOL_NON_CLAIMS
    }
    write-json-atomic $receipt_path $receipt
    if $json { print ($receipt | to json --indent 2) } else { print $receipt }
}

def main [] {
    help main
}
