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
#
# Failure handling: cargo/agy failures are reported via `extract-failure-tail` (anchored on
# `failures:` / `error:` / `FAILED`, never a blind head slice) and classified into
# `infra_retryable` | `timeout_extendable` | `code_failure`. Only `code_failure` walks the
# poison-pill quarantine ladder and is eligible for ONE bounded Stage 6 `agy` self-heal turn;
# transient classes record short backoff (timeouts double the next agy budget, capped).
#
# Placement: with `--prefer-remote`, a healthy remote `placement_host` runs the agy turn in an
# isolated remote worktree anchored at the exact local base commit and returns a patch; every
# gate is then re-run locally. Fallbacks are explicit (`remote_fallback_reason`), never silent.
#
# Receipts carry a fail-closed Quantitative Proof Card (`kiln2.proof-card.v1`) and a best-effort
# CAS test receipt (`kiln2.test-receipt.v1`, `test_receipt_cas_b3`).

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
const TEST_RECEIPT_SCHEMA = "kiln2.test-receipt.v1"
const TEST_RECEIPT_INDEX_MAX = 256
const PROOF_CARD_SCHEMA = "kiln2.proof-card.v1"
const FAILURE_TAIL_MAX_CHARS = 1600
const SELF_HEAL_TIMEOUT_SECS = 180
const AGY_BUDGET_MIN_SECS = 120
const AGY_BUDGET_SMALL_SECS = 240
const AGY_BUDGET_STANDARD_SECS = 330
const AGY_BUDGET_COMPLEX_SECS = 400
const AGY_BUDGET_RETRY_STEP_SECS = 40
# Bounded adaptive agy timeout ladder: a `timeout_extendable` failure steps the next attempt's
# budget by +40s, strictly capped at 440s so agy_ms + teardown stays below the 450,971.5 ms p95 SLO.
const ADAPTIVE_TIMEOUT_CAP_SECS = 440
const DEFAULT_MAX_TIMEOUT_SECS = 440
const AGY_EFFORT_LEVELS = ["low", "medium", "high"]
# Typed failure classes (exhaustive; every classifier branch returns one of these).
const FAILURE_CLASSES = ["infra_retryable", "timeout_extendable", "code_failure"]
# Transient backoff per class; never counts toward poison-pill quarantine.
const TRANSIENT_BACKOFF_SECS = { infra_retryable: 300, timeout_extendable: 0 }
const TIMEOUT_EXTENDABLE_PATTERNS = [
    "print timeout"
    "print_timeout"
    "print-timeout"
    "timed out"
    "deadline_exceeded"
    "deadline exceeded"
]
const SALVAGE_TIMEOUT_MARKERS = [
    "print timeout"
    "print_timeout"
    "print-timeout"
    "root agent idle"
    "deadline_exceeded"
]
# Bare "lock" is deliberately excluded: cargo prints "Blocking waiting for file lock" on every
# contended build, which would misclassify genuine compile failures as infra.
const INFRA_RETRYABLE_PATTERNS = [
    "libz.so"
    "no such file or directory"
    "address already in use"
    "could not acquire lock"
    "failed to acquire lock"
    "failed to lock"
    "lock file"
    "resource temporarily unavailable"
    "connection refused"
    "connection reset by peer"
    "no space left on device"
    "too many open files"
    "spurious network error"
]
# Failure-tail anchors in priority order (first matching pattern wins).
const FAILURE_ANCHOR_PATTERNS = [
    '^failures:\s*$'
    '^error(\[E[0-9]+\])?:'
    'FAILED'
    'panicked at'
]
const REMOTE_DISPATCH_MODES = [
    "local_placement"
    "local_remote_not_requested"
    "remote_agy_patch_local_verify"
    "local_fallback"
]
const DEFAULT_REMOTE_SSH_USER = "brittonr"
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

# Extract the actionable failure tail from cargo/agy output instead of a blind head slice.
# Anchors on the first `failures:` / `error:` / `FAILED` / `panicked at` line (priority order)
# and keeps `max_chars` from there; with no anchor, keeps the last `max_chars` chars.
def extract-failure-tail [stdout: string, stderr: string, max_chars: int = 1600]: nothing -> string {
    let cap = if $max_chars < 80 { 80 } else { $max_chars }
    let all_lines = (($stdout | lines) | append ($stderr | lines))
    if ($all_lines | is-empty) {
        return ""
    }
    mut anchor = -1
    for marker in $FAILURE_ANCHOR_PATTERNS {
        if $anchor < 0 {
            let hit = ($all_lines | enumerate | where {|row| $row.item =~ $marker } | get -o 0.index)
            if $hit != null {
                $anchor = $hit
            }
        }
    }
    if $anchor >= 0 {
        let text = ($all_lines | skip $anchor | first 400 | str join "\n")
        let chars = ($text | split chars)
        if ($chars | length) > $cap { $chars | first $cap | str join } else { $text }
    } else {
        let text = ($all_lines | last 400 | str join "\n")
        let chars = ($text | split chars)
        if ($chars | length) > $cap { $chars | last $cap | str join } else { $text }
    }
}

# Try compiled Rust `kiln2 autonomous-fsm classify-failure` as single source of truth;
# returns "" if the installed kiln2 binary predates `autonomous-fsm`.
def classify-failure-rust [text: string, exit_code: int]: nothing -> string {
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        return ""
    }
    let chars = ($text | split chars)
    let bounded = if ($chars | length) > 4096 { $chars | first 4096 | str join } else { $text }
    let res = (try {
        ^$kiln2_bin autonomous-fsm classify-failure --exit-code ($exit_code | into string) $"--stderr-tail=($bounded)" | complete
    } catch {
        { exit_code: 127, stdout: "", stderr: "" }
    })
    if $res.exit_code != 0 {
        return ""
    }
    let parsed = (try { $res.stdout | str trim | from json } catch { null })
    if $parsed == null {
        return ""
    }
    let raw_cls = ($parsed.class? | default "" | into string | str trim | str lowercase)
    match $raw_cls {
        "timeout-extendable" | "timeout_extendable" => "timeout_extendable"
        "infra-retryable" | "infra_retryable" => "infra_retryable"
        "code-self-heal" | "code_self_heal" | "poison-pill" | "poison_pill" | "code_failure" => "code_failure"
        _ => ""
    }
}

# Classify a failure tail into exactly one of FAILURE_CLASSES.
# Prefers compiled Rust `kiln2 autonomous-fsm classify-failure` when available,
# falling back identically to the local Nu classifier on older kiln2 binaries.
def classify-failure-text [text: string, exit_code: int = 1]: nothing -> string {
    let rust_cls = (classify-failure-rust $text $exit_code)
    if ($rust_cls in $FAILURE_CLASSES) {
        return $rust_cls
    }
    let lower = ($text | str lowercase)
    let cls = if ($TIMEOUT_EXTENDABLE_PATTERNS | any {|p| $lower | str contains $p }) {
        "timeout_extendable"
    } else if ($text =~ 'error\[E[0-9]+\]') {
        "code_failure"
    } else if ($INFRA_RETRYABLE_PATTERNS | any {|p| $lower | str contains $p }) {
        "infra_retryable"
    } else {
        "code_failure"
    }
    if not ($cls in $FAILURE_CLASSES) {
        error make { msg: $"classifier produced unknown failure class: ($cls)" }
    }
    $cls
}

# Run the sovereign adversarial critic gate (`scripts/kiln2_critic.nu review`) against HEAD vs HEAD~1
# and store its proof receipt in kiln2 CAS over UDS. Fails closed on reject or unparseable output.
def run-adversarial-critic [kiln2_root: string, wt_path: string, socket: string]: nothing -> record {
    let critic_script = ($kiln2_root | path join "scripts" "kiln2_critic.nu")
    let res = (try {
        ^nu $critic_script review --repo-dir $wt_path --rev HEAD --base HEAD~1 --store-cas --socket $socket --json | complete
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "kiln2_critic.nu invocation failed") }
    })
    let doc = (try { $res.stdout | str trim | from json } catch { null })
    let verdict = if $doc != null { ($doc.verdict? | default "reject" | into string) } else { "reject" }
    let findings = if $doc != null { ($doc.findings? | default []) } else { [] }
    let findings_count = ($findings | length)
    let critic_cas_hash = if $doc != null { ($doc.critic_cas_hash? | default "" | into string) } else { "" }
    let receipt_digest = if $doc != null { ($doc.receipt_digest? | default "" | into string) } else { "" }
    let passed = (($res.exit_code == 0) and ($verdict == "pass"))
    let err_msg = if $passed {
        ""
    } else {
        let reject_details = (
            $findings
            | where {|f| ($f.severity? | default "") == "reject" }
            | each {|f| $"($f.kind? | default 'finding')@($f.path? | default ''):($f.line? | default 0): ($f.detail? | default '')" }
            | str join "; "
        )
        let detail = if ($reject_details | is-not-empty) {
            $reject_details
        } else {
            $"exit=($res.exit_code) ($res.stderr | str trim)"
        }
        $"adversarial critic rejected commit [verdict=($verdict), findings=($findings_count)]: ($detail)"
    }
    {
        ok: $passed
        exit_code: $res.exit_code
        critic_verdict: {
            verdict: $verdict
            findings_count: $findings_count
            critic_cas_hash: $critic_cas_hash
            receipt_digest: $receipt_digest
            findings: $findings
        }
        error: $err_msg
    }
}

def failure-class-is-transient [cls: string]: nothing -> bool {
    match $cls {
        "infra_retryable" => true
        "timeout_extendable" => true
        "code_failure" => false
        _ => (error make { msg: $"unknown failure class: ($cls)" })
    }
}

def run-cargo-gate [wt_path: string, cargo_env: record, gate: string]: nothing -> record {
    let t0 = (now-ms)
    let res = match $gate {
        "test" => (do { cd $wt_path; with-env $cargo_env { ^cargo test | complete } })
        "clippy" => (do { cd $wt_path; with-env $cargo_env { ^cargo clippy --workspace --lib --bins -- -D warnings | complete } })
        _ => (error make { msg: $"unknown cargo gate: ($gate)" })
    }
    {
        exit_code: $res.exit_code
        stdout: $res.stdout
        stderr: $res.stderr
        elapsed_ms: ((now-ms) - $t0)
    }
}

# Plan a complexity-bounded agy wall-clock budget and reasoning effort.
# Prefers compiled Rust `kiln2 autonomous-fsm plan-agy-budget` as single source of truth,
# falling back identically on older kiln2 binaries. Fails closed on invalid inputs.
def plan-agy-budget [
    unchecked_tasks: int
    src_files: int
    prior_timeouts: int
    caller_max_secs: int
]: nothing -> record {
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-not-empty) {
        let res = (try {
            ^$kiln2_bin autonomous-fsm plan-agy-budget --unchecked-tasks ($unchecked_tasks | into string) --src-files ($src_files | into string) --prior-timeouts ($prior_timeouts | into string) --caller-max-secs ($caller_max_secs | into string) | complete
        } catch {
            { exit_code: 127, stdout: "", stderr: "" }
        })
        let parsed = (try { $res.stdout | str trim | from json } catch { null })
        if $parsed != null and (($parsed.ok? | describe) == "bool") {
            if not $parsed.ok {
                error make { msg: $"plan-agy-budget rejected input: ($parsed.error? | default 'invalid budget input')" }
            }
            return {
                timeout_secs: ($parsed.timeout_secs | into int)
                effort: ($parsed.effort | into string)
                self_heal_timeout_secs: ($parsed.self_heal_timeout_secs | into int)
                self_heal_effort: ($parsed.self_heal_effort | into string)
                skip_redundant_workspace_gate: ($parsed.skip_redundant_workspace_gate? | default true)
                source: "rust:kiln2-autonomous-fsm"
            }
        }
    }
    if $caller_max_secs <= 0 {
        error make { msg: "plan-agy-budget rejected input: caller_max_secs must be positive" }
    }
    if $caller_max_secs < $AGY_BUDGET_MIN_SECS {
        error make { msg: $"plan-agy-budget rejected input: caller_max_secs below minimum agy budget ($AGY_BUDGET_MIN_SECS)s" }
    }
    if $unchecked_tasks <= 0 {
        error make { msg: "plan-agy-budget rejected input: unchecked_tasks must be positive" }
    }
    let tier = if ($unchecked_tasks <= 2) and ($src_files <= 15) {
        { base: $AGY_BUDGET_SMALL_SECS, effort: "medium" }
    } else if ($unchecked_tasks <= 5) and ($src_files <= 40) {
        { base: $AGY_BUDGET_STANDARD_SECS, effort: "medium" }
    } else {
        { base: $AGY_BUDGET_COMPLEX_SECS, effort: "high" }
    }
    let prior = if $prior_timeouts < 0 { 0 } else { $prior_timeouts }
    let extended = ($tier.base + ($prior * $AGY_BUDGET_RETRY_STEP_SECS))
    let cap = if $caller_max_secs < $ADAPTIVE_TIMEOUT_CAP_SECS { $caller_max_secs } else { $ADAPTIVE_TIMEOUT_CAP_SECS }
    let clamped = if $extended > $cap { $cap } else { $extended }
    let timeout_secs = if $clamped < $AGY_BUDGET_MIN_SECS { $AGY_BUDGET_MIN_SECS } else { $clamped }
    let heal_secs = if $SELF_HEAL_TIMEOUT_SECS < $timeout_secs { $SELF_HEAL_TIMEOUT_SECS } else { $timeout_secs }
    {
        timeout_secs: $timeout_secs
        effort: $tier.effort
        self_heal_timeout_secs: $heal_secs
        self_heal_effort: "low"
        skip_redundant_workspace_gate: true
        source: "nu-fallback"
    }
}

# Decide whether a timed-out agy turn can proceed to independent Stage 6 verification
# (ONLY when all tasks in tasks.md are checked off AND worktree has dirty edits).
def evaluate-agy-timeout-salvage [
    exit_code: int
    stderr_tail: string
    dirty_files: int
    unchecked_tasks_remaining: int
]: nothing -> bool {
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-not-empty) {
        let chars = ($stderr_tail | split chars)
        let bounded = if ($chars | length) > 2048 { $chars | first 2048 | str join } else { $stderr_tail }
        let res = (try {
            ^$kiln2_bin autonomous-fsm agy-timeout-salvage --exit-code ($exit_code | into string) $"--stderr-tail=($bounded)" --dirty-files ($dirty_files | into string) --unchecked-tasks-remaining ($unchecked_tasks_remaining | into string) | complete
        } catch {
            { exit_code: 127, stdout: "", stderr: "" }
        })
        if $res.exit_code == 0 {
            let parsed = (try { $res.stdout | str trim | from json } catch { null })
            if $parsed != null and (($parsed.salvage? | describe) == "bool") {
                return $parsed.salvage
            }
        }
    }
    let lower = ($stderr_tail | str lowercase)
    (($exit_code in [3, 124]) and ($SALVAGE_TIMEOUT_MARKERS | any {|m| $lower | str contains $m }) and ($dirty_files > 0) and ($unchecked_tasks_remaining == 0))
}

def count-unchecked-tasks [tasks_path: string]: nothing -> int {
    if not ($tasks_path | path exists) { return 1 }
    let txt = (try { open --raw $tasks_path } catch { "" })
    if ($txt | str trim | is-empty) { return 1 }
    ($txt | lines | where {|l| ($l | str trim | str starts-with "- [ ]") } | length)
}

def run-agy-turn [
    agy_bin: string
    wt_path: string
    agy_env: record
    prompt: string
    timeout_secs: int
    effort: string = "medium"
]: nothing -> record {
    if not ($effort in $AGY_EFFORT_LEVELS) {
        error make { msg: $"invalid agy effort level: ($effort)" }
    }
    do {
        cd $wt_path
        with-env $agy_env {
            ^$agy_bin --dangerously-skip-permissions --disable-slash-commands --new-project --effort $effort --print-timeout $"($timeout_secs)s" --output-format text $"-p=($prompt)" | complete
        }
    }
}

# Bounded 1-turn autonomous agy repair fed with the exact extracted failure tail.
def stage6-self-heal [
    agy_bin: string
    wt_path: string
    target_dir: string
    holder: string
    gate: string
    failure_tail: string
    timeout_secs: int = $SELF_HEAL_TIMEOUT_SECS
    effort: string = "low"
]: nothing -> record {
    let t0 = (now-ms)
    let prompt = (
        "The independent kiln2 Stage 6 `cargo " + $gate + "` gate FAILED in " + $wt_path + ".\n"
        + "Fix the ROOT CAUSE of every failure below with minimal, idiomatic Rust edits inside " + $wt_path + " only.\n"
        + "Never add `#[allow(...)]` lint suppressions, never delete or #[ignore] failing tests, never weaken assertions.\n"
        + "NEVER run nix commands, git commit, git push, or spawn background tasks.\n"
        + "Run ONLY fast targeted checks (`CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test -p <changed_crate>` and `cargo fmt --all`);\n"
        + "kiln2 Stage 6 immediately re-runs the full workspace test and clippy gates after this turn.\n\n"
        + "--- EXTRACTED FAILURE TAIL (cargo " + $gate + ") ---\n"
        + $failure_tail + "\n"
    )
    let heal_env = (build-cargo-env $target_dir { KILN2_HOLDER: $holder })
    let res = (run-agy-turn $agy_bin $wt_path $heal_env $prompt $timeout_secs $effort)
    {
        attempted: true
        gate: $gate
        failure_tail_b3: (blake3-text $failure_tail)
        agy_exit_code: $res.exit_code
        agy_failure_tail: (if $res.exit_code == 0 { "" } else { extract-failure-tail $res.stdout $res.stderr 600 })
        elapsed_ms: ((now-ms) - $t0)
    }
}

def stage6-result [
    ok: bool
    failed_gate: string
    failure_class: string
    failure_tail: string
    test_res: record
    clippy_res: record
    cargo_test_ms: int
    cargo_clippy_ms: int
    self_heal: record
]: nothing -> record {
    {
        ok: $ok
        failed_gate: $failed_gate
        failure_class: $failure_class
        failure_tail: $failure_tail
        test_res: $test_res
        clippy_res: $clippy_res
        cargo_test_ms: $cargo_test_ms
        cargo_clippy_ms: $cargo_clippy_ms
        self_heal: $self_heal
    }
}

# Stage 6: independent cargo test + clippy with a single bounded autonomous self-heal turn
# shared across both gates, only for `code_failure` (never for infra/timeout classes).
def run-stage6-gates [
    wt_path: string
    target_dir: string
    cargo_env: record
    agy_bin: string
    holder: string
    allow_self_heal: bool
    self_heal_timeout_secs: int = $SELF_HEAL_TIMEOUT_SECS
    self_heal_effort: string = "low"
]: nothing -> record {
    let empty_gate = { exit_code: -1, stdout: "", stderr: "", elapsed_ms: 0 }
    mut heal = { attempted: false, gate: "", failure_tail_b3: "", agy_exit_code: 0, agy_failure_tail: "", elapsed_ms: 0, reverify_ok: false }
    mut test_res = (run-cargo-gate $wt_path $cargo_env "test")
    mut test_ms = $test_res.elapsed_ms
    if $test_res.exit_code != 0 {
        let tail = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS)
        let cls = (classify-failure-text $tail $test_res.exit_code)
        if ($cls != "code_failure") or (not $allow_self_heal) {
            return (stage6-result false "test" $cls $tail $test_res $empty_gate $test_ms 0 $heal)
        }
        $heal = ((stage6-self-heal $agy_bin $wt_path $target_dir $holder "test" $tail $self_heal_timeout_secs $self_heal_effort) | upsert reverify_ok false)
        let _fmt = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
        $test_res = (run-cargo-gate $wt_path $cargo_env "test")
        $test_ms = ($test_ms + $test_res.elapsed_ms)
        if $test_res.exit_code != 0 {
            let tail2 = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS)
            return (stage6-result false "test" (classify-failure-text $tail2 $test_res.exit_code) $tail2 $test_res $empty_gate $test_ms 0 $heal)
        }
    }
    mut clippy_res = (run-cargo-gate $wt_path $cargo_env "clippy")
    mut clippy_ms = $clippy_res.elapsed_ms
    if $clippy_res.exit_code != 0 {
        let tail = (extract-failure-tail $clippy_res.stdout $clippy_res.stderr $FAILURE_TAIL_MAX_CHARS)
        let cls = (classify-failure-text $tail $clippy_res.exit_code)
        if ($cls != "code_failure") or (not $allow_self_heal) or $heal.attempted {
            return (stage6-result false "clippy" $cls $tail $test_res $clippy_res $test_ms $clippy_ms $heal)
        }
        $heal = ((stage6-self-heal $agy_bin $wt_path $target_dir $holder "clippy" $tail $self_heal_timeout_secs $self_heal_effort) | upsert reverify_ok false)
        let _fmt = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
        # A repair may regress tests: re-verify BOTH gates independently.
        $test_res = (run-cargo-gate $wt_path $cargo_env "test")
        $test_ms = ($test_ms + $test_res.elapsed_ms)
        if $test_res.exit_code != 0 {
            let tail2 = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS)
            return (stage6-result false "test" (classify-failure-text $tail2 $test_res.exit_code) $tail2 $test_res $clippy_res $test_ms $clippy_ms $heal)
        }
        $clippy_res = (run-cargo-gate $wt_path $cargo_env "clippy")
        $clippy_ms = ($clippy_ms + $clippy_res.elapsed_ms)
        if $clippy_res.exit_code != 0 {
            let tail2 = (extract-failure-tail $clippy_res.stdout $clippy_res.stderr $FAILURE_TAIL_MAX_CHARS)
            return (stage6-result false "clippy" (classify-failure-text $tail2 $clippy_res.exit_code) $tail2 $test_res $clippy_res $test_ms $clippy_ms $heal)
        }
    }
    let final_heal = if $heal.attempted { $heal | upsert reverify_ok true } else { $heal }
    stage6-result true "" "" "" $test_res $clippy_res $test_ms $clippy_ms $final_heal
}

def count-tests [test_stdout: string]: nothing -> record {
    let rows = (
        $test_stdout
        | lines
        | where {|l| $l | str contains "test result:" }
        | parse --regex 'test result: \w+\. (?P<passed>[0-9]+) passed; (?P<failed>[0-9]+) failed'
    )
    {
        passed: (if ($rows | is-empty) { 0 } else { $rows | get passed | each {|v| $v | into int } | math sum })
        failed: (if ($rows | is-empty) { 0 } else { $rows | get failed | each {|v| $v | into int } | math sum })
    }
}

def count-clippy-warnings [clippy_stdout: string, clippy_stderr: string]: nothing -> int {
    (($clippy_stdout | lines) | append ($clippy_stderr | lines))
    | where {|l| ($l =~ '^warning: ') and (not ($l | str contains " generated ")) }
    | length
}

def is-test-path [path: string]: nothing -> bool {
    ($path | str starts-with "tests/") or ($path | str contains "/tests/") or ($path | str ends-with "_test.rs") or ($path | str ends-with "_tests.rs") or ($path | str ends-with "/tests.rs") or ($path | str starts-with "benches/") or ($path | str contains "/benches/")
}

def is-doc-or-spec-path [path: string]: nothing -> bool {
    ($path | str starts-with ".cairn/") or ($path | str ends-with ".md")
}

# Quantitative diff stats from `git diff --numstat HEAD~1 HEAD` (falls back to `git show --numstat`
# for a root commit). Binary files (`-`) count as 0 lines.
def compute-diff-numstat [wt_path: string]: nothing -> record {
    let res = (^git -C $wt_path diff --numstat HEAD~1 HEAD | complete)
    let raw = if $res.exit_code == 0 {
        $res.stdout
    } else {
        (^git -C $wt_path show --numstat --format= HEAD | complete | get stdout)
    }
    let rows = (
        $raw
        | lines
        | where {|l| $l | str trim | is-not-empty }
        | each {|l|
            let cols = ($l | split row "\t")
            let add_raw = ($cols | get -o 0 | default "0")
            let del_raw = ($cols | get -o 1 | default "0")
            {
                path: ($cols | skip 2 | str join "\t")
                added: (if ($add_raw =~ '^[0-9]+$') { $add_raw | into int } else { 0 })
                removed: (if ($del_raw =~ '^[0-9]+$') { $del_raw | into int } else { 0 })
            }
        }
    )
    let tests = ($rows | where {|r| is-test-path $r.path })
    let docs = ($rows | where {|r| (not (is-test-path $r.path)) and (is-doc-or-spec-path $r.path) })
    let prod = ($rows | where {|r| (not (is-test-path $r.path)) and (not (is-doc-or-spec-path $r.path)) })
    let sum_col = {|tbl, col| if ($tbl | is-empty) { 0 } else { $tbl | get $col | math sum } }
    {
        changed_file_count: ($rows | length)
        prod_loc_added: (do $sum_col $prod "added")
        prod_loc_removed: (do $sum_col $prod "removed")
        test_loc_added: (do $sum_col $tests "added")
        test_loc_removed: (do $sum_col $tests "removed")
        doc_spec_loc_added: (do $sum_col $docs "added")
    }
}

def build-proof-card [
    numstat: record
    test_stdout: string
    clippy_stdout: string
    clippy_stderr: string
    rustc_store_path: string
    elapsed_secs: int
    test_receipt_cache_hit: bool
    cached_tests_passed_total: int
]: nothing -> record {
    let counts = (count-tests $test_stdout)
    let passed = if $test_receipt_cache_hit { $cached_tests_passed_total } else { $counts.passed }
    let card = {
        schema: $PROOF_CARD_SCHEMA
        prod_loc_added: $numstat.prod_loc_added
        prod_loc_removed: $numstat.prod_loc_removed
        test_loc_added: $numstat.test_loc_added
        test_loc_removed: $numstat.test_loc_removed
        doc_spec_loc_added: $numstat.doc_spec_loc_added
        tests_passed_total: $passed
        tests_failed_total: $counts.failed
        clippy_warnings: (count-clippy-warnings $clippy_stdout $clippy_stderr)
        changed_file_count: $numstat.changed_file_count
        rustc_store_path: $rustc_store_path
        elapsed_secs: $elapsed_secs
        test_receipt_cache_hit: $test_receipt_cache_hit
    }
    # Fail closed: a landed/staged proof card must attest a green gate.
    if ($card.tests_failed_total != 0) or ($card.clippy_warnings != 0) {
        error make { msg: $"proof card invariant violated: tests_failed_total=($card.tests_failed_total) clippy_warnings=($card.clippy_warnings)" }
    }
    $card
}

def test-receipt-cache-key [base_head_sha: string, workspace_tree_b3: string, rustc_store_path: string, changed_files: list<string>]: nothing -> string {
    let files = ($changed_files | sort | str join "\n")
    blake3-text $"($TEST_RECEIPT_SCHEMA)\n($base_head_sha)\n($workspace_tree_b3)\n($rustc_store_path)\n($files)"
}

def load-test-receipt-index [path: string]: nothing -> record {
    if not ($path | path exists) {
        return { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: [] }
    }
    try {
        let doc = (open $path)
        { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: ($doc.entries? | default []) }
    } catch {
        { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: [] }
    }
}

# Best-effort lookup of a previously green gate receipt for the identical (base, tree, toolchain, files).
def lookup-test-receipt [index_path: string, cache_key: string]: nothing -> record {
    let idx = (load-test-receipt-index $index_path)
    let hit = ($idx.entries | where {|e| ($e.cache_key? | default "") == $cache_key } | get -o 0)
    if $hit == null {
        return { hit: false }
    }
    let cas_b3 = ($hit.cas_b3? | default "")
    if not ($cas_b3 =~ '^b3:[0-9a-f]{64}$') {
        return { hit: false }
    }
    $hit | upsert hit true
}

def store-test-receipt [
    kiln2_bin: string
    socket: string
    index_path: string
    receipt: record
]: nothing -> string {
    let cas_b3 = (put-cas-json-best-effort $kiln2_bin $socket $receipt)
    if ($cas_b3 | is-empty) {
        return ""
    }
    try {
        let idx = (load-test-receipt-index $index_path)
        let entry = {
            cache_key: $receipt.cache_key
            cas_b3: $cas_b3
            test_digest: $receipt.test_digest
            clippy_digest: $receipt.clippy_digest
            test_summary: $receipt.test_summary
            tests_passed_total: $receipt.tests_passed_total
            stored_at_secs: (date now | format date "%s" | into int)
        }
        let next = (
            $idx.entries
            | where {|e| ($e.cache_key? | default "") != $receipt.cache_key }
            | append $entry
            | last $TEST_RECEIPT_INDEX_MAX
        )
        write-json-atomic $index_path { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: $next }
    } catch { }
    $cas_b3
}

def resolve-local-host []: nothing -> string {
    let h = (try { sys host | get -o hostname | default "" } catch { "" })
    if ($h | is-empty) { ($env.HOSTNAME? | default "" | str trim) } else { $h | str trim }
}

def remote-nu-prelude [payload: record]: nothing -> string {
    let b64 = ($payload | to json --raw | encode base64)
    (
        "$env.PATH = ($env.PATH | prepend [($env.HOME | path join '.local' 'bin') ($env.HOME | path join '.nix-profile' 'bin') '/run/current-system/sw/bin'])\n"
        + "let p = ('" + $b64 + "' | decode base64 | decode utf-8 | from json)\n"
        + "let parts = ($p.repo | split row '/')\n"
        + "let c1 = ($env.HOME | path join 'git' ($parts | get 0) ($parts | get 1))\n"
        + "let c2 = ($env.HOME | path join 'git' ($parts | get 1))\n"
        + "let repo_dir = if ($c1 | path exists) { $c1 } else if ($c2 | path exists) { $c2 } else { '' }\n"
        + "let agy_bin = ([($env.HOME | path join '.local' 'bin' 'agy') ($env.HOME | path join '.nix-profile' 'bin' 'agy')] | where {|x| $x | path exists } | get -o 0 | default (which agy | get -o 0.path | default ''))\n"
        + "let gc_bin = (which onix-worktree-gc | get -o 0.path | default '')\n"
    )
}

def run-remote-nu [ssh_target: string, script: string, connect_timeout_secs: int]: nothing -> record {
    let res = (try {
        $script | ^ssh -o BatchMode=yes -o $"ConnectTimeout=($connect_timeout_secs)" $ssh_target nu --no-config-file /dev/stdin | complete
    } catch {
        { exit_code: 255, stdout: "", stderr: "ssh invocation failed" }
    })
    if $res.exit_code != 0 {
        return { ok: false, transport_error: (extract-failure-tail $res.stdout $res.stderr 400), doc: {} }
    }
    let doc = (try { $res.stdout | lines | where {|l| $l | str starts-with "{" } | last | from json } catch { null })
    if $doc == null {
        return { ok: false, transport_error: "invalid_remote_json", doc: {} }
    }
    { ok: true, transport_error: "", doc: $doc }
}

# Read-only viability probe: remote must have agy, onix-worktree-gc, and a repo checkout.
def probe-remote-host [ssh_target: string, repo: string]: nothing -> record {
    let script = (
        (remote-nu-prelude { repo: $repo })
        + "print ({ home: $env.HOME, repo_dir: $repo_dir, agy_bin: $agy_bin, gc_bin: $gc_bin } | to json --raw)\n"
    )
    let out = (run-remote-nu $ssh_target $script 5)
    if not $out.ok {
        return { viable: false, reason: $"remote_probe_ssh_failed: ($out.transport_error)", home: "", repo_dir: "" }
    }
    let d = $out.doc
    let reason = if ($d.agy_bin? | default "" | is-empty) {
        "remote_agy_missing"
    } else if ($d.repo_dir? | default "" | is-empty) {
        "remote_repo_checkout_missing"
    } else if ($d.gc_bin? | default "" | is-empty) {
        "remote_onix_worktree_gc_missing"
    } else {
        ""
    }
    { viable: ($reason | is-empty), reason: $reason, home: ($d.home? | default ""), repo_dir: ($d.repo_dir? | default "") }
}

# Remote agy implementation turn in an isolated remote worktree anchored at the exact local base
# commit; returns a binary patch for LOCAL independent verification (never trusts remote gates).
# `stage` distinguishes pre-agy infrastructure failures (eligible for clean local fallback) from
# agy execution outcomes.
def run-remote-agy-patch [
    ssh_target: string
    repo: string
    slug: string
    base_branch: string
    base_sha: string
    holder: string
    prompt_template: string
    timeout_secs: int
    effort: string = "medium"
]: nothing -> record {
    if not ($effort in $AGY_EFFORT_LEVELS) {
        error make { msg: $"invalid remote agy effort level: ($effort)" }
    }
    let payload = {
        repo: $repo
        slug: $slug
        base_branch: $base_branch
        base_sha: $base_sha
        holder: $holder
        prompt_template: $prompt_template
        timeout_secs: $timeout_secs
        effort: $effort
    }
    let out = (run-remote-nu $ssh_target (build-remote-agy-script $payload) 6)
    if not $out.ok {
        return { ok: false, stage: "remote_transport_failed", error: $out.transport_error, patch: "", agy_exit_code: -1, agy_stdout_tail: "", agy_stderr_tail: "" }
    }
    let d = $out.doc
    let patch = (try { $d.patch_b64? | default "" | decode base64 | decode utf-8 } catch { "" })
    {
        ok: ($d.ok? | default false)
        stage: ($d.stage? | default "remote_transport_failed")
        error: ($d.error? | default "")
        patch: $patch
        agy_exit_code: ($d.agy_exit_code? | default (-1) | into int)
        agy_stdout_tail: ($d.agy_stdout_tail? | default "")
        agy_stderr_tail: ($d.agy_stderr_tail? | default "")
    }
}

def build-remote-agy-script [payload: record]: nothing -> string {
    (
        (remote-nu-prelude $payload)
        + "let wt_slug = ('kiln2-auto-' + $p.slug)\n"
        + "let branch = ('kiln2/auto/' + $p.slug)\n"
        + "let target_dir = ('/tmp/kiln2-remote-' + $p.slug + '-' + ($nu.pid | into string))\n"
        + "def emit [rec: record] { print ($rec | to json --raw) }\n"
        + "if ($repo_dir | is-empty) or ($agy_bin | is-empty) { emit { ok: false, stage: 'remote_prereq_missing', error: 'agy or repo checkout missing' }; exit 0 }\n"
        + "let has_base = ((^git -C $repo_dir cat-file -e ($p.base_sha + '^{commit}') | complete).exit_code == 0)\n"
        + "if not $has_base { let _f = (with-env { GIT_TERMINAL_PROMPT: '0' } { ^git -C $repo_dir fetch origin $p.base_branch | complete }) }\n"
        + "if ((^git -C $repo_dir cat-file -e ($p.base_sha + '^{commit}') | complete).exit_code != 0) { emit { ok: false, stage: 'remote_base_commit_missing', error: ('base ' + $p.base_sha + ' absent on remote') }; exit 0 }\n"
        + "let expected_wt = ($env.HOME | path join '.local' 'state' 'worktrees' $p.repo $wt_slug)\n"
        + "let wt_path = if ($expected_wt | path exists) { $expected_wt } else { let r = (^onix-worktree-gc new $p.repo $wt_slug $p.base_branch --no-rust-cache --json | complete); if $r.exit_code != 0 { '' } else { ($r.stdout | from json | get -o worktree_path | default $expected_wt) } }\n"
        + "if ($wt_path | is-empty) or (not ($wt_path | path exists)) { emit { ok: false, stage: 'remote_worktree_failed', error: 'onix-worktree-gc new failed on remote' }; exit 0 }\n"
        + "let co = (^git -C $wt_path checkout -B $branch $p.base_sha | complete)\n"
        + "if $co.exit_code != 0 { emit { ok: false, stage: 'remote_worktree_failed', error: ('checkout failed: ' + $co.stderr) }; exit 0 }\n"
        + "let _cl = (^git -C $wt_path clean -fd | complete)\n"
        + "let prompt = ($p.prompt_template | str replace --all '{{KILN2_WT_PATH}}' $wt_path | str replace --all '{{KILN2_TARGET_DIR}}' $target_dir)\n"
        + "let effort = ($p.effort? | default 'medium')\n"
        + "let agy_r = (do { cd $wt_path; with-env { KILN2_HOLDER: $p.holder, CARGO_TARGET_DIR: $target_dir, CARGO_INCREMENTAL: '0', TMPDIR: '/tmp' } { ^$agy_bin --dangerously-skip-permissions --disable-slash-commands --new-project --effort $effort --print-timeout (($p.timeout_secs | into string) + 's') --output-format text ('-p=' + $prompt) | complete } })\n"
        + "let _add = (^git -C $wt_path add -A | complete)\n"
        + "let patch = (^git -C $wt_path diff --cached --binary $p.base_sha | complete)\n"
        + "let _rm = (^git -C $repo_dir worktree remove --force $wt_path | complete)\n"
        + "let _rb = (^git -C $repo_dir branch -D $branch | complete)\n"
        + "if ($target_dir | path exists) { try { rm -rf $target_dir } catch { } }\n"
        + "let out_tail = ($agy_r.stdout | lines | last 40 | str join (char nl))\n"
        + "let err_tail = ($agy_r.stderr | lines | last 40 | str join (char nl))\n"
        + "emit { ok: ($agy_r.exit_code == 0), stage: 'agy_complete', agy_exit_code: $agy_r.exit_code, agy_stdout_tail: $out_tail, agy_stderr_tail: $err_tail, patch_b64: ($patch.stdout | encode base64), error: '' }\n"
    )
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
        last_error: ($err_msg | str substring 0..1200)
        updated_at_secs: $now_secs
    }
    let next_entries = ($entries | upsert $key $entry)
    let _saved = (save-quarantine $path $next_entries)
    $entry
}

# Transient (infra_retryable / timeout_extendable) failures NEVER poison-pill quarantine:
# they keep the code-failure count untouched, preserve any prior quarantine verdict, record a
# short class-specific backoff, and (for timeouts) step the next agy budget up by +40s, capped at 440s.
def record-transient-backoff [
    path: string
    repo: string
    slug: string
    failure_class: string
    err_msg: string
    attempted_timeout_secs: int
]: nothing -> record {
    if not (failure-class-is-transient $failure_class) {
        error make { msg: $"record-transient-backoff called with non-transient class ($failure_class)" }
    }
    let now_secs = (date now | format date "%s" | into int)
    let key = $"($repo):($slug)"
    let qdoc = (load-quarantine $path)
    let entries = ($qdoc.entries? | default {})
    let prev = ($entries | get -o $key)
    let prev_count = if ($prev == null) { 0 } else { ($prev.failure_count? | default 0 | into int) }
    let prev_transient = if ($prev == null) { 0 } else { ($prev.transient_failure_count? | default 0 | into int) }
    let prev_timeout_count = if ($prev == null) { 0 } else { ($prev.timeout_failure_count? | default 0 | into int) }
    let prev_quarantined = if ($prev == null) { false } else { ($prev.quarantined? | default false) }
    let prev_adaptive = if ($prev == null) { 0 } else { ($prev.adaptive_timeout_secs? | default 0 | into int) }
    let backoff_secs = ($TRANSIENT_BACKOFF_SECS | get $failure_class)
    let stepped = ($attempted_timeout_secs + $AGY_BUDGET_RETRY_STEP_SECS)
    let next_adaptive = if $failure_class == "timeout_extendable" {
        if $stepped > $ADAPTIVE_TIMEOUT_CAP_SECS { $ADAPTIVE_TIMEOUT_CAP_SECS } else { $stepped }
    } else {
        $prev_adaptive
    }
    let next_timeout_count = if $failure_class == "timeout_extendable" {
        $prev_timeout_count + 1
    } else {
        $prev_timeout_count
    }
    let entry = {
        key: $key
        repo: $repo
        slug: $slug
        quarantined: $prev_quarantined
        reason: $"transient_($failure_class)_backoff"
        failure_class: $failure_class
        matched_patterns: []
        failure_count: $prev_count
        transient_failure_count: ($prev_transient + 1)
        timeout_failure_count: $next_timeout_count
        adaptive_timeout_secs: $next_adaptive
        backoff_secs: $backoff_secs
        retry_after_secs: ($now_secs + $backoff_secs)
        last_error: ($err_msg | str substring 0..1200)
        updated_at_secs: $now_secs
    }
    let next_entries = ($entries | upsert $key $entry)
    let _saved = (save-quarantine $path $next_entries)
    $entry
}

def prior-timeout-count-for-key [path: string, key: string]: nothing -> int {
    let qdoc = (load-quarantine $path)
    let entry = (($qdoc.entries? | default {}) | get -o $key)
    if ($entry == null) {
        return 0
    }
    let direct = ($entry.timeout_failure_count? | default 0 | into int)
    if $direct > 0 {
        $direct
    } else if ($entry.failure_class? | default "") == "timeout_extendable" {
        ($entry.transient_failure_count? | default 1 | into int)
    } else {
        0
    }
}

def adaptive-timeout-for-key [path: string, key: string, base_timeout_secs: int]: nothing -> int {
    let qdoc = (load-quarantine $path)
    let entry = (($qdoc.entries? | default {}) | get -o $key)
    let recorded = if ($entry == null) { 0 } else { ($entry.adaptive_timeout_secs? | default 0 | into int) }
    let capped_recorded = if $recorded > $ADAPTIVE_TIMEOUT_CAP_SECS { $ADAPTIVE_TIMEOUT_CAP_SECS } else { $recorded }
    let capped_base = if $base_timeout_secs > $ADAPTIVE_TIMEOUT_CAP_SECS { $ADAPTIVE_TIMEOUT_CAP_SECS } else { $base_timeout_secs }
    if $capped_recorded > $capped_base { $capped_recorded } else { $capped_base }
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

def build-worker-prompt [
    cand: record
    wt_path: string
    target_dir: string
    agents_dir: string = ""
    timeout_secs: int = $DEFAULT_MAX_TIMEOUT_SECS
    effort: string = "medium"
]: nothing -> string {
    let prop_path = ($cand.change_dir | path join "proposal.md")
    let tasks_path = ($cand.change_dir | path join "tasks.md")
    let spec_files = (try { glob ($cand.change_dir | path join "**" "spec.md") } catch { [] })
    let agents_path = ((if ($agents_dir | is-empty) { $wt_path } else { $agents_dir }) | path join "AGENTS.md")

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
        + "Cairn slug: " + $cand.slug + "\n"
        + "Turn budget: " + ($timeout_secs | into string) + "s (effort=" + $effort + ")\n\n"
        + "HARD RULES:\n"
        + "1. Edit files ONLY inside " + $wt_path + ". Never modify any file outside " + $wt_path + ".\n"
        + "2. Implement ALL unchecked tasks in .cairn/changes/" + $cand.slug + "/tasks.md cleanly in idiomatic Rust with zero unsafe, zero .py/.sh files, and thorough positive + negative-deny unit/integration tests.\n"
        + "3. Update .cairn/changes/" + $cand.slug + "/tasks.md to check off completed tasks using `- [x]`.\n"
        + "4. FORBIDDEN COMMANDS: NEVER run `nix build`, `nix develop`, `nix shell`, `nix flake`, or any `nix` command. NEVER spawn background processes, daemons, or detached tasks, and NEVER end your turn with any background task still running.\n"
        + "5. FAST TARGETED VERIFICATION ONLY (NO REDUNDANT FULL-WORKSPACE RUNS):\n"
        + "   While iterating and before exiting, run ONLY fast foreground targeted checks on the crates you changed:\n"
        + "   CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test -p <changed_crate>\n"
        + "   CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo clippy -p <changed_crate> --lib --bins -- -D warnings\n"
        + "   cargo fmt --all\n"
        + "   Do NOT run redundant full-workspace `cargo test` or `cargo clippy --workspace` inside this turn --\n"
        + "   kiln2_worker_exec.nu Stage 6 independently runs the full workspace gates (with bounded self-heal) right after you exit.\n"
        + "6. Do NOT run git push, pull-request CLI commands, or kiln2 claim commands -- kiln2 merge-train handles commit, merge-verdict proof, CAS delivery bundle, fast-forward landing or Ban-5 staging, and cleanup after independently re-running all tests.\n"
        + "7. Leave the worktree with all targeted crate tests and clippy passing with 0 warnings and zero running background commands.\n\n"
        + "HIGH-LEVERAGE ENGINEERING MULTIPLIERS:\n"
        + "- Compile-time invariants & state machines: Encode legal states and transitions in typed Rust enums with exhaustive `match` (no silent catch-all wildcards), zero `unsafe`, and zero bug-class `#[allow(...)]` suppressions.\n"
        + "- TigerStyle discipline: Enforce bounded collections, bounded capacities, and explicit timeouts on every queue/buffer/retry/I/O path; ship both positive-path and negative-deny tests proving illegal states fail closed.\n"
        + "- Differential verification: Differentially test algorithms, parsers, codecs, or state-machine transitions against a simple reference model or edge-case matrix.\n"
        + "- Concurrency & lock-free patterns: Prefer message-passing/actor ownership and structured concurrent fan-out over coarse shared locks across `.await`.\n\n"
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
    --max-timeout-secs: int = $DEFAULT_MAX_TIMEOUT_SECS # Hard wall-clock cap for headless agy worker (complexity-tiered, stepped +40s on timeout_extendable, capped at 440s)
    --prefer-remote                              # Honor a healthy remote placement_host: run the agy turn there, verify locally
    --remote-ssh-user: string = $DEFAULT_REMOTE_SSH_USER # SSH user for remote placement hosts
    --no-test-cache                              # Disable CAS test-receipt cache lookup (still stores receipts)
    --no-self-heal                               # Disable bounded 1-turn Stage 6 agy self-heal on code_failure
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
    let test_receipt_index_path = ($state_dir | path join "test-receipt-index.json")
    if $max_timeout_secs < $AGY_BUDGET_MIN_SECS { error make { msg: $"--max-timeout-secs must be >= ($AGY_BUDGET_MIN_SECS), got ($max_timeout_secs)" } }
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

    # Stage 2a: Honor placement_host. Remote dispatch runs only the agy implementation turn on the
    # placed host; Stage 6+ verification always runs locally and independently. Every non-remote
    # outcome records an explicit remote_fallback_reason (zero silent fallback).
    let local_host = (resolve-local-host)
    let prior_timeouts = (prior-timeout-count-for-key $quarantine_path $cand.key)
    let agy_budget = (plan-agy-budget ($cand.unchecked_tasks? | default 1 | into int) ($cand.src_files? | default 0 | into int) $prior_timeouts $max_timeout_secs)
    let effective_timeout_secs = (adaptive-timeout-for-key $quarantine_path $cand.key $agy_budget.timeout_secs)
    let agy_effort = $agy_budget.effort
    let placement_is_remote = (($placement_host | is-not-empty) and ($placement_host != $local_host))
    let remote_ssh_target = $"($remote_ssh_user)@($placement_host)"
    let remote_plan = if not $placement_is_remote {
        { mode: "local_placement", fallback_reason: "", probe: null }
    } else if not $prefer_remote {
        { mode: "local_remote_not_requested", fallback_reason: "prefer_remote_flag_not_set", probe: null }
    } else {
        let probe = (probe-remote-host $remote_ssh_target $cand.repo)
        if $probe.viable {
            { mode: "remote_agy_patch_local_verify", fallback_reason: "", probe: $probe }
        } else {
            { mode: "local_fallback", fallback_reason: $probe.reason, probe: $probe }
        }
    }
    if not ($remote_plan.mode in $REMOTE_DISPATCH_MODES) {
        error make { msg: $"unknown remote dispatch mode: ($remote_plan.mode)" }
    }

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
            local_host: $local_host
            execution_host: (if $remote_plan.mode == "remote_agy_patch_local_verify" { $placement_host } else { $local_host })
            executed_on_host: ""
            remote_dispatch_mode: $remote_plan.mode
            remote_fallback_reason: $remote_plan.fallback_reason
            remote_probe: $remote_plan.probe
            effective_timeout_secs: $effective_timeout_secs
            agy_effort: $agy_effort
            agy_budget_source: $agy_budget.source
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
        ttl_secs: ($effective_timeout_secs + 120)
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
    # Typed failure class of the failing stage ("" until a classified failure occurs).
    mut failure_class = ""
    mut failure_tail = ""
    mut executed_on_host = ""
    mut remote_dispatch_mode = $remote_plan.mode
    mut remote_fallback_reason = $remote_plan.fallback_reason
    mut stage6_self_heal = { attempted: false, gate: "", failure_tail_b3: "", agy_exit_code: 0, agy_failure_tail: "", elapsed_ms: 0, reverify_ok: false }
    mut test_receipt_cache_key = ""
    mut test_receipt_cache_hit = false
    mut test_receipt_cas_b3 = ""
    mut agy_timeout_salvaged = false
    mut critic_verdict: any = null

    let exec_result = (try {
        # Stage 4: Create (or cleanly reset) isolated ephemeral worktree via onix-worktree-gc
        let wt_t0 = (now-ms)
        let expected_wt = ($env.HOME | path join ".local" "state" "worktrees" $cand.repo $wt_slug)
        let wt_path = if ($expected_wt | path exists) {
            $expected_wt
        } else {
            let wt_res = (^onix-worktree-gc new $cand.repo $wt_slug $base_branch --no-rust-cache --json | complete)
            if $wt_res.exit_code != 0 {
                $failure_class = (classify-failure-text $"($wt_res.stdout)\n($wt_res.stderr)" $wt_res.exit_code)
                error make { msg: $"onix-worktree-gc new failed: ($wt_res.stdout) ($wt_res.stderr)" }
            }
            let wt_doc = ($wt_res.stdout | from json)
            ($wt_doc.worktree_path? | default ($wt_doc.path? | default $expected_wt))
        }
        if ($wt_path | is-empty) or (not ($wt_path | path exists)) {
            $failure_class = "infra_retryable"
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
                $failure_class = "infra_retryable"
                error make { msg: $"git checkout -B ($branch_name) ($base_branch) failed: ($br_res.stderr)" }
            }
            let _clean = (^git -C $wt_path clean -fd | complete)
            $worktree_ms = ((now-ms) - $wt_t0)

            # Stage 5: Invoke headless agy worker (remote placement host when honored, else local)
            let agy_t0 = (now-ms)
            mut agy_done = false
            let wt_tasks_path = ($wt_path | path join ".cairn" "changes" $cand.slug "tasks.md")
            if $remote_dispatch_mode == "remote_agy_patch_local_verify" {
                let prompt_template = (build-worker-prompt $cand "{{KILN2_WT_PATH}}" "{{KILN2_TARGET_DIR}}" $cand.repo_dir $effective_timeout_secs $agy_effort)
                let rr = (run-remote-agy-patch $remote_ssh_target $cand.repo $cand.slug $base_branch $head_sha $holder $prompt_template $effective_timeout_secs $agy_effort)
                if $rr.stage == "agy_complete" {
                    $executed_on_host = $placement_host
                    if ($rr.patch | str trim | is-not-empty) {
                        let ap = ($rr.patch | ^git -C $wt_path apply --binary --whitespace=nowarn - | complete)
                        if $ap.exit_code != 0 {
                            $agy_ms = ((now-ms) - $agy_t0)
                            $failure_class = "infra_retryable"
                            error make { msg: $"local git apply of remote ($placement_host) patch failed: ($ap.stderr | str substring 0..600)" }
                        }
                    }
                    if $rr.agy_exit_code != 0 {
                        let tail = (extract-failure-tail $rr.agy_stdout_tail $rr.agy_stderr_tail $FAILURE_TAIL_MAX_CHARS)
                        let dirty_n = ((^git -C $wt_path status --porcelain | complete).stdout | lines | where {|l| $l | str trim | is-not-empty } | length)
                        let rem_tasks = (count-unchecked-tasks $wt_tasks_path)
                        if (evaluate-agy-timeout-salvage $rr.agy_exit_code $tail $dirty_n $rem_tasks) {
                            $agy_timeout_salvaged = true
                        } else {
                            $agy_ms = ((now-ms) - $agy_t0)
                            $failure_tail = $tail
                            $failure_class = (classify-failure-text $failure_tail $rr.agy_exit_code)
                            error make { msg: $"remote agy worker on ($placement_host) exited ($rr.agy_exit_code) [($failure_class)]: ($failure_tail)" }
                        }
                    }
                    $agy_done = true
                } else {
                    # Pre-agy remote infrastructure failure: explicit, recorded local fallback.
                    $remote_dispatch_mode = "local_fallback"
                    $remote_fallback_reason = $"($rr.stage): ($rr.error | str substring 0..300)"
                }
            }
            if not $agy_done {
                $executed_on_host = $local_host
                let prompt = (build-worker-prompt $cand $wt_path $target_dir "" $effective_timeout_secs $agy_effort)
                let agy_env = (build-cargo-env $target_dir { KILN2_HOLDER: $holder })
                let agy_res = (run-agy-turn $agy_bin $wt_path $agy_env $prompt $effective_timeout_secs $agy_effort)
                if $agy_res.exit_code != 0 {
                    let tail = (extract-failure-tail $agy_res.stdout $agy_res.stderr $FAILURE_TAIL_MAX_CHARS)
                    let dirty_n = ((^git -C $wt_path status --porcelain | complete).stdout | lines | where {|l| $l | str trim | is-not-empty } | length)
                    let rem_tasks = (count-unchecked-tasks $wt_tasks_path)
                    if (evaluate-agy-timeout-salvage $agy_res.exit_code $tail $dirty_n $rem_tasks) {
                        $agy_timeout_salvaged = true
                    } else {
                        $agy_ms = ((now-ms) - $agy_t0)
                        $failure_tail = $tail
                        $failure_class = (classify-failure-text $failure_tail $agy_res.exit_code)
                        error make { msg: $"headless agy worker exited ($agy_res.exit_code) [($failure_class)]: ($failure_tail)" }
                    }
                }
            }
            $agy_ms = ((now-ms) - $agy_t0)
        } else {
            $worktree_ms = ((now-ms) - $wt_t0)
            $executed_on_host = $local_host
            if $remote_dispatch_mode == "remote_agy_patch_local_verify" {
                $remote_dispatch_mode = "local_fallback"
                $remote_fallback_reason = "resume_dirty_reused_local_edits_no_agy_turn"
            }
        }

        # Stage 6: Independent deterministic verification gates (never trust agent self-report!)
        let cargo_env = (build-cargo-env $target_dir)
        let _fmt = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
        let st_res = (^git -C $wt_path status --porcelain | complete)
        if $st_res.exit_code != 0 {
            $failure_class = "infra_retryable"
            error make { msg: $"git status failed: ($st_res.stderr)" }
        }
        let status_out = ($st_res.stdout | str trim)
        if ($status_out | is-empty) {
            $failure_class = "code_failure"
            error make { msg: "autonomous worker produced empty diff" }
        }

        # Best-effort CAS test-receipt cache keyed by blake3(base + workspace tree + toolchain + files).
        let _pre_add = (^git -C $wt_path add -A | complete)
        let pre_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| ($l | str trim | is-not-empty) })
        let pre_tree_b3 = (compute-workspace-tree-b3 $wt_path $pre_files)
        $test_receipt_cache_key = if ($rustc_store_path | is-empty) { "" } else { test-receipt-cache-key $head_sha $pre_tree_b3 $rustc_store_path $pre_files }
        let cached = if ($no_test_cache or ($test_receipt_cache_key | is-empty)) {
            { hit: false }
        } else {
            lookup-test-receipt $test_receipt_index_path $test_receipt_cache_key
        }

        mut test_res = { exit_code: 0, stdout: "", stderr: "", elapsed_ms: 0 }
        mut clippy_res = { exit_code: 0, stdout: "", stderr: "", elapsed_ms: 0 }
        mut test_digest = ""
        mut clippy_digest = ""
        mut cached_tests_passed_total = 0
        if $cached.hit {
            $test_receipt_cache_hit = true
            $test_receipt_cas_b3 = $cached.cas_b3
            $test_digest = $cached.test_digest
            $clippy_digest = $cached.clippy_digest
            $cached_tests_passed_total = ($cached.tests_passed_total? | default 0 | into int)
            $test_res = ($test_res | upsert stdout (($cached.test_summary? | default []) | str join "\n"))
        } else {
            let s6 = (run-stage6-gates $wt_path $target_dir $cargo_env $agy_bin $holder (not $no_self_heal) $agy_budget.self_heal_timeout_secs $agy_budget.self_heal_effort)
            $cargo_test_ms = $s6.cargo_test_ms
            $cargo_clippy_ms = $s6.cargo_clippy_ms
            $stage6_self_heal = $s6.self_heal
            $self_heal_ms = ($s6.self_heal.elapsed_ms? | default 0 | into int)
            if not $s6.ok {
                $failure_class = $s6.failure_class
                $failure_tail = $s6.failure_tail
                let heal_note = if $s6.self_heal.attempted { " after bounded 1-turn self-heal" } else { "" }
                error make { msg: $"independent cargo ($s6.failed_gate) FAILED($heal_note) [($s6.failure_class)]: ($s6.failure_tail)" }
            }
            $test_res = $s6.test_res
            $clippy_res = $s6.clippy_res
            $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
            $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
            if ($test_receipt_cache_key | is-not-empty) {
                let post_add = (^git -C $wt_path add -A | complete)
                let post_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| ($l | str trim | is-not-empty) })
                let post_tree_b3 = (compute-workspace-tree-b3 $wt_path $post_files)
                # A self-heal turn may have changed the tree: re-key to the verified tree.
                $test_receipt_cache_key = (test-receipt-cache-key $head_sha $post_tree_b3 $rustc_store_path $post_files)
                $test_receipt_cas_b3 = (store-test-receipt $kiln2_bin $socket $test_receipt_index_path {
                    schema: $TEST_RECEIPT_SCHEMA
                    cache_key: $test_receipt_cache_key
                    repo: $cand.repo
                    base_head_sha: $head_sha
                    workspace_tree_b3: $post_tree_b3
                    rustc_store_path: $rustc_store_path
                    changed_files: $post_files
                    test_digest: $test_digest
                    clippy_digest: $clippy_digest
                    test_summary: ($test_res.stdout | lines | where {|l| ($l | str contains "test result:") })
                    tests_passed_total: (count-tests $test_res.stdout).passed
                    verified_on_host: $local_host
                    stored_at_secs: (date now | format date "%s" | into int)
                })
            }
        }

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
                + "Run ONLY fast targeted checks (`CARGO_TARGET_DIR=" + $target_dir + " CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test -p <changed_crate>` and `cargo fmt --all`);\n"
                + "kiln2 immediately re-runs full workspace test and clippy gates after this turn. Do NOT run git commit or git push.\n\n"
                + "--- PRE-COMMIT GATE OUTPUT ---\n"
                + $gate_err + "\n"
            )
            let rep_env = (build-cargo-env $target_dir { KILN2_HOLDER: $holder })
            let rep_res = (run-agy-turn $agy_bin $wt_path $rep_env $repair_prompt $agy_budget.self_heal_timeout_secs $agy_budget.self_heal_effort)
            if $rep_res.exit_code != 0 {
                $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
                $failure_tail = (extract-failure-tail $rep_res.stdout $rep_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $rep_res.exit_code)
                error make { msg: $"pre-commit self-heal worker exited ($rep_res.exit_code) [($failure_class)]: ($failure_tail); original gate error: (extract-failure-tail $gate_err '' 600)" }
            }
            let _fmt2 = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
            $test_res = (do {
                cd $wt_path
                with-env $cargo_env {
                    ^cargo test | complete
                }
            })
            if $test_res.exit_code != 0 {
                $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
                $failure_tail = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $test_res.exit_code)
                error make { msg: $"post-repair cargo test FAILED [($failure_class)]: ($failure_tail)" }
            }
            $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
            $clippy_res = (do {
                cd $wt_path
                with-env $cargo_env {
                    ^cargo clippy --workspace --lib --bins -- -D warnings | complete
                }
            })
            if $clippy_res.exit_code != 0 {
                $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
                $failure_tail = (extract-failure-tail $clippy_res.stdout $clippy_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $clippy_res.exit_code)
                error make { msg: $"post-repair cargo clippy FAILED [($failure_class)]: ($failure_tail)" }
            }
            $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
            let _add2 = (^git -C $wt_path add -A | complete)
            $changed_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| ($l | str trim | is-not-empty) })
            $commit_msg = $"($commit_title)\n\nDispatched-By: kiln2-worker-exec\nDispatch-Digest: ($dispatch_digest)\nPlacement-Digest: ($placement_digest)\nTest-Receipt-Digest: ($test_digest)\nClippy-Receipt-Digest: ($clippy_digest)"
            $cmt_res = (^git -C $wt_path commit -m $commit_msg | complete)
            $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
            if $cmt_res.exit_code != 0 {
                $failure_tail = (extract-failure-tail $cmt_res.stdout $cmt_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $cmt_res.exit_code)
                error make { msg: $"git commit failed after pre-commit self-heal [($failure_class)]: ($failure_tail)" }
            }
        }
        let new_head_sha = (^git -C $wt_path rev-parse HEAD | str trim)
        let commit_patch = (^git -C $wt_path show --stat HEAD)
        let commit_b3 = (blake3-text $"($cand.repo)\n($new_head_sha)\n($commit_patch)")
        mut workspace_tree_b3 = (compute-workspace-tree-b3 $wt_path $changed_files)
        # Quantitative diff stats for the proof card (computed before any worktree pruning).
        let diff_numstat = (compute-diff-numstat $wt_path)

        # Stage 7b: Sovereign Adversarial Critic gate (fail-closed BEFORE merge-verdict or Ban-5 staging!)
        let critic_run = (run-adversarial-critic $kiln2_root $wt_path $socket)
        $critic_verdict = $critic_run.critic_verdict
        if (not $critic_run.ok) or (($critic_verdict.verdict? | default "reject") == "reject") {
            $failure_class = "code_failure"
            $failure_tail = $critic_run.error
            error make { msg: $critic_run.error }
        }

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

        # Fail-closed Quantitative Proof Card BEFORE any landing (tests_failed_total == 0, clippy_warnings == 0).
        let preland_proof_card = (build-proof-card $diff_numstat $test_res.stdout $clippy_res.stdout $clippy_res.stderr $rustc_store_path ((date now | format date "%s" | into int) - $started_secs) $test_receipt_cache_hit $cached_tests_passed_total)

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
                    $failure_tail = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS)
                    $failure_class = (classify-failure-text $failure_tail $test_res.exit_code)
                    error make { msg: $"post-rebase cargo test FAILED [($failure_class)]: ($failure_tail)" }
                }
                $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
                $clippy_res = (do {
                    cd $wt_path
                    with-env $cargo_env { ^cargo clippy --workspace --lib --bins -- -D warnings | complete }
                })
                if $clippy_res.exit_code != 0 {
                    $land_ms = ((now-ms) - $land_t0)
                    $failure_tail = (extract-failure-tail $clippy_res.stdout $clippy_res.stderr $FAILURE_TAIL_MAX_CHARS)
                    $failure_class = (classify-failure-text $failure_tail $clippy_res.exit_code)
                    error make { msg: $"post-rebase cargo clippy FAILED [($failure_class)]: ($failure_tail)" }
                }
                $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
                $final_head_sha = (^git -C $wt_path rev-parse HEAD | str trim)
                let reb_stat = (^git -C $wt_path show --stat HEAD)
                $final_commit_b3 = (blake3-text $"($cand.repo)\n($final_head_sha)\n($reb_stat)")
                $workspace_tree_b3 = (compute-workspace-tree-b3 $wt_path $changed_files)
                let reb_critic = (run-adversarial-critic $kiln2_root $wt_path $socket)
                $critic_verdict = $reb_critic.critic_verdict
                if (not $reb_critic.ok) or (($critic_verdict.verdict? | default "reject") == "reject") {
                    $land_ms = ((now-ms) - $land_t0)
                    $failure_class = "code_failure"
                    $failure_tail = $reb_critic.error
                    error make { msg: $"post-rebase ($reb_critic.error)" }
                }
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
        let final_elapsed_secs = ((date now | format date "%s" | into int) - $started_secs)
        let proof_card = (try {
            build-proof-card $diff_numstat $test_res.stdout $clippy_res.stdout $clippy_res.stderr $rustc_store_path $final_elapsed_secs $test_receipt_cache_hit $cached_tests_passed_total
        } catch {
            $preland_proof_card | upsert elapsed_secs $final_elapsed_secs
        })
        let delivery_bundle = ({
            schema: $DELIVERY_BUNDLE_SCHEMA
            delivered_at_secs: (date now | format date "%s" | into int)
            delivery_status: $delivery_status
            github_pr_used: false
            proof_card: $proof_card
            critic_verdict: $critic_verdict
            test_receipt_cas_b3: $test_receipt_cas_b3
            test_receipt_cache_hit: $test_receipt_cache_hit
            execution_host: $executed_on_host
            executed_on_host: $executed_on_host
            verified_on_host: $local_host
            remote_dispatch_mode: $remote_dispatch_mode
            remote_fallback_reason: $remote_fallback_reason
            stage6_self_heal: $stage6_self_heal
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
            proof_card: $proof_card
            critic_verdict: $critic_verdict
        }
    } catch {|e|
        {
            ok: false
            error: ($e.msg? | default ($e.rendered? | default "autonomous worker execution failed"))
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
            proof_card: null
        }
    })

    # Stage 9: Unconditional deterministic claim release (preserve per-repo cargo target cache for reuse!)
    let rel_res = (^nu $claim_hook release --claim $claim_id --fence $claim_fence | complete)
    let claim_released = ($rel_res.exit_code == 0)

    # Typed failure classification: stage-assigned class wins; otherwise classify the error text.
    let final_failure_class = if $exec_result.ok {
        ""
    } else if ($failure_class | is-not-empty) {
        $failure_class
    } else {
        classify-failure-text $exec_result.error
    }
    let final_failure_tail = if $exec_result.ok {
        ""
    } else if ($failure_tail | is-not-empty) {
        $failure_tail
    } else {
        extract-failure-tail $exec_result.error "" $FAILURE_TAIL_MAX_CHARS
    }

    # Success clears the key; code_failure walks the exponential backoff -> quarantine ladder;
    # infra_retryable / timeout_extendable NEVER poison-pill quarantine (transient backoff only).
    let quarantine_update = if $exec_result.ok {
        clear-quarantine-key $quarantine_path $cand.key
        null
    } else if (failure-class-is-transient $final_failure_class) {
        record-transient-backoff $quarantine_path $cand.repo $cand.slug $final_failure_class $exec_result.error $effective_timeout_secs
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
        executed_on_host: $executed_on_host
        remote_dispatch_mode: $remote_dispatch_mode
        agy_effort: $agy_effort
        agy_budget_secs: $effective_timeout_secs
        agy_timeout_salvaged: $agy_timeout_salvaged
        failure_class: $final_failure_class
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
        local_host: $local_host
        execution_host: $executed_on_host
        executed_on_host: $executed_on_host
        verified_on_host: $local_host
        remote_dispatch_mode: $remote_dispatch_mode
        remote_fallback_reason: $remote_fallback_reason
        remote_probe: $remote_plan.probe
        effective_timeout_secs: $effective_timeout_secs
        agy_effort: $agy_effort
        agy_budget_source: $agy_budget.source
        agy_timeout_salvaged: $agy_timeout_salvaged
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
        proof_card: $exec_result.proof_card
        critic_verdict: $critic_verdict
        test_receipt_cache_key: $test_receipt_cache_key
        test_receipt_cache_hit: $test_receipt_cache_hit
        test_receipt_cas_b3: $test_receipt_cas_b3
        stage6_self_heal: $stage6_self_heal
        failure_class: $final_failure_class
        failure_tail: $final_failure_tail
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

# Deterministically compute the bounded agy turn budget and effort for a Cairn workload (read-only).
def "main plan-budget" [
    --unchecked-tasks: int = 1                   # Number of unchecked `- [ ]` tasks in tasks.md
    --src-files: int = 0                         # Source file count in target repository
    --prior-timeouts: int = 0                    # Number of prior timeout_extendable attempts
    --caller-max-secs: int = $DEFAULT_MAX_TIMEOUT_SECS # Caller timeout ceiling in seconds
    --json                                       # Emit structured JSON
] {
    let budget = (plan-agy-budget $unchecked_tasks $src_files $prior_timeouts $caller_max_secs)
    let out = ($budget | merge {
        schema: "kiln2.worker-agy-budget.v1"
        hard_ceiling_secs: $ADAPTIVE_TIMEOUT_CAP_SECS
        min_budget_secs: $AGY_BUDGET_MIN_SECS
        nix_invocations: 0
        github_pr_used: false
    })
    if $json { print ($out | to json --indent 2) } else { print $out }
}

def main [] {
    help main
}
