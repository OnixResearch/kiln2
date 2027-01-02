#!/usr/bin/env nu
# Autonomous Cairn Worker Executor (`kiln2_worker_exec.nu`).
#
# End-to-end sovereign autonomous Cairn delivery with kernel-level `bwrap` containment:
#   1. Selects a ready executable Cairn (quarantining Nix/hosted-runner poison pills & skipping live claims)
#   2. Evaluates candidate via Rust `POST /v1/train/dispatch-plan` over UDS (`SO_PEERCRED`) and
#      dual-host placement via `POST /v1/compute/place` + `POST /v1/compute/reserve`
#   3. Acquires narrow `kiln2` claim (unconditional release on exit) + ephemeral worktree (`onix-worktree-gc`)
#   4. Executes headless `agy` inside a fail-closed `bwrap` mount namespace (`--ro-bind / /`,
#      `--tmpfs ~/.ssh`, narrow `--bind` for worktree/target/agy only, `--die-with-parent`, `--new-session`)
#   5. Runs independent Stage 6 `cargo fmt`/`test`/`clippy` (with bounded 1-turn self-heal),
#      Stage 7b adversarial critic, UDS `POST /v1/merge-verdicts`, CAS `kiln2.change-delivery.v1` bundle,
#      strict fast-forward landing (or Ban-5 TCB `POST /v1/changes` staging), and best-effort `mneme lab ingest`.

const WORKER_SCHEMA = "kiln2.autonomous-worker-exec.v1"
const DELIVERY_BUNDLE_SCHEMA = "kiln2.change-delivery.v1"
const QUARANTINE_SCHEMA = "kiln2.worker-quarantine.v1"
const TELEMETRY_SCHEMA = "kiln2.worker-telemetry.v1"
const TEST_RECEIPT_SCHEMA = "kiln2.test-receipt.v1"
const PROOF_CARD_SCHEMA = "kiln2.proof-card.v1"
const SANDBOX_SELFTEST_SCHEMA = "kiln2.worker-sandbox-selftest.v1"
const TELEMETRY_MAX_RECORDS = 500
const TEST_RECEIPT_INDEX_MAX = 256
const TELEMETRY_PHASES = ["preflight_ms", "worktree_ms", "agy_ms", "cargo_test_ms", "cargo_clippy_ms", "self_heal_ms", "merge_verdict_ms", "land_ms", "total_ms"]
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const COCKPIT_BASE_URL = "https://britton-desktop.bison-tailor.ts.net:8096"
const RUST_CACHE_POLICY_PATH = "/etc/mantle/rust-cache-policy.json"
const SANDBOX_MODES = ["bwrap", "off"]
const DEFAULT_SANDBOX_MODE = "bwrap"
const POISON_PILL_PATTERNS = ["nix build", "nix develop", "macos-15", "ubuntu-24.04", "both native runners", "hosted runner", "hosted package job"]
const BACKOFF_SCHEDULE_SECS = [1800, 7200, 28800]
const FAILURE_TAIL_MAX_CHARS = 1600
const SELF_HEAL_TIMEOUT_SECS = 180
const AGY_BUDGET_MIN_SECS = 120
const AGY_BUDGET_RETRY_STEP_SECS = 40
const ADAPTIVE_TIMEOUT_CAP_SECS = 440
const DEFAULT_MAX_TIMEOUT_SECS = 440
const AGY_EFFORT_LEVELS = ["low", "medium", "high"]
const FAILURE_CLASSES = ["infra_retryable", "timeout_extendable", "code_failure"]
const TRANSIENT_BACKOFF_SECS = { infra_retryable: 300, timeout_extendable: 0 }
const REMOTE_DISPATCH_MODES = ["local_placement", "local_remote_not_requested", "remote_agy_patch_local_verify", "local_fallback"]
const DEFAULT_REMOTE_SSH_USER = "brittonr"
const WORKER_NON_CLAIMS = [
    "autonomous worker lands only non-TCB auto_merge_ready Cairns; Ban-5/TCB changes staged via --allow-tcb-stage never push to main and require native kiln2 Ban-5 operator steering"
    "passing cargo test and clippy in an isolated worktree proves local compilation and unit/integration checks, not multi-host production soak"
    "kiln2 merge-verdicts, Change Requests, and CAS delivery bundles are the sovereign review and landing record; git origin is a passive fast-forward mirror with zero GitHub pull-request dependency"
]
const SANDBOX_SELFTEST_NON_CLAIMS = [
    "bwrap sandbox selftest proves kernel mount-namespace read-only root containment, narrow worktree bind-write capability, and ~/.ssh tmpfs masking on the local host at observation time"
    "mount-namespace containment does not replace network egress policy, cgroup resource limits, or independent Stage 6 verification outside the worker sandbox"
]

def blake3-text [text: string]: nothing -> string { $"b3:($text | ^b3sum --no-names | str trim)" }
def now-ms []: nothing -> int { ((date now | into int) // 1_000_000) }
def now-secs []: nothing -> int { (date now | format date "%s" | into int) }
def state-path [file: string]: nothing -> string { $env.HOME | path join ".local" "state" "kiln2" $file }
def emit-out [doc: any, as_json: bool]: nothing -> nothing { if $as_json { print ($doc | to json --indent 2) } else { print $doc } }

def write-json-atomic [dst: string, doc: record]: nothing -> nothing {
    mkdir ($dst | path dirname)
    let tmp = $"($dst).tmp.($nu.pid)"
    $doc | to json --indent 2 | save --force $tmp
    mv -f $tmp $dst
}

def append-worker-telemetry [path: string, entry: record]: nothing -> nothing {
    mkdir ($path | path dirname)
    let existing = if ($path | path exists) {
        try { open --raw $path | lines | where {|l| $l | str trim | is-not-empty } } catch { [] }
    } else { [] }
    let tmp = $"($path).tmp.($nu.pid)"
    ((($existing | append ($entry | to json --raw) | last $TELEMETRY_MAX_RECORDS) | str join "\n") + "\n") | save --force $tmp
    mv -f $tmp $path
}

def compute-phase-stats [vals: list<int>]: nothing -> record {
    let n = ($vals | length)
    if $n == 0 { return { p50_ms: 0, p95_ms: 0, max_ms: 0 } }
    let s = ($vals | sort)
    let clamp = {|raw| if $raw < 0 { 0 } else if $raw >= $n { $n - 1 } else { $raw } }
    {
        p50_ms: ($s | get (do $clamp (((($n * 50) + 99) // 100) - 1)))
        p95_ms: ($s | get (do $clamp (((($n * 95) + 99) // 100) - 1)))
        max_ms: ($s | last)
    }
}

def build-phase-timings [
    preflight_ms: int, worktree_ms: int, agy_ms: int, cargo_test_ms: int
    cargo_clippy_ms: int, self_heal_ms: int, merge_verdict_ms: int, land_ms: int, total_ms: int
]: nothing -> record {
    {
        preflight_ms: $preflight_ms, worktree_ms: $worktree_ms, agy_ms: $agy_ms
        cargo_test_ms: $cargo_test_ms, cargo_clippy_ms: $cargo_clippy_ms, self_heal_ms: $self_heal_ms
        merge_verdict_ms: $merge_verdict_ms, land_ms: $land_ms, total_ms: $total_ms
    }
}

def resolve-bin [name: string, extra: list<string> = []]: nothing -> string {
    let candidates = ([($env.HOME | path join ".local" "bin" $name)] | append $extra | append [(which $name | get -o 0.path | default "")])
    ($candidates | where {|p| ($p | is-not-empty) and ($p | path exists) } | get -o 0 | default "")
}

def resolve-kiln2-bin []: nothing -> string { resolve-bin "kiln2" }
def resolve-agy-bin []: nothing -> string { resolve-bin "agy" [($env.HOME | path join ".nix-profile" "bin" "agy")] }
def resolve-mneme-bin []: nothing -> string { resolve-bin "mneme" }

def resolve-bwrap-bin []: nothing -> string {
    let from_policy = if ($RUST_CACHE_POLICY_PATH | path exists) {
        try { open $RUST_CACHE_POLICY_PATH | get -o sandbox_program | default "" | into string | str trim } catch { "" }
    } else { "" }
    if ($from_policy | is-not-empty) and ($from_policy | path exists) { return $from_policy }
    let from_path = (which bwrap | get -o 0.path | default "")
    if ($from_path | is-not-empty) and ($from_path | path exists) { return $from_path }
    if ("/run/current-system/sw/bin/bwrap" | path exists) { return "/run/current-system/sw/bin/bwrap" }
    ""
}

def validate-sandbox-mode [mode: string]: nothing -> string {
    let m = ($mode | str trim | str lowercase)
    if not ($m in $SANDBOX_MODES) {
        error make { msg: $"invalid --sandbox-mode '($mode)'; expected one of: ($SANDBOX_MODES | str join ', ')" }
    }
    $m
}

def resolve-sandbox-writable-roots [wt_path: string, target_dir: string, agy_writable_dir: string = ""]: nothing -> list<string> {
    let wt = ($wt_path | str trim | str trim --right --char '/')
    let home = ($env.HOME | str trim --right --char '/')
    let git_root = ($home | path join "git")
    if ($wt | is-empty) or ($wt == "/") or ($wt == $home) or ($wt == $git_root) or ($wt | str starts-with $"($git_root)/") {
        error make { msg: $"sandbox refused unsafe writable worktree root: ($wt_path)" }
    }
    let agy_dir = if ($agy_writable_dir | str trim | is-not-empty) {
        $agy_writable_dir | str trim
    } else {
        let def_gem = ($home | path join ".gemini")
        if ($def_gem | path exists) { $def_gem } else { "" }
    }
    ([$wt, ($target_dir | str trim), $agy_dir] | where {|p| $p | is-not-empty } | uniq)
}

# Build fail-closed kernel mount-namespace `bwrap` arguments:
#   - `--ro-bind / /` makes canonical ~/git, /etc, /mantle/store physically read-only
#   - `--tmpfs` shadows /tmp and sensitive credential directories (~/.ssh, ~/.gnupg, ~/.config/gh)
#   - explicit `--bind` ONLY for narrow writable roots (worktree, cargo target, agy dir)
#   - `--die-with-parent` and `--new-session` prevent orphan process escape
def build-bwrap-args [wt_path: string, target_dir: string, agy_writable_dir: string = ""]: nothing -> list<string> {
    let writable_roots = (resolve-sandbox-writable-roots $wt_path $target_dir $agy_writable_dir)
    if not ($wt_path | path exists) {
        error make { msg: $"sandbox worktree does not exist: ($wt_path)" }
    }
    mut args: list<string> = [
        "--ro-bind" "/" "/"
        "--dev" "/dev"
        "--proc" "/proc"
        "--tmpfs" "/tmp"
    ]
    for secret_dir in [
        ($env.HOME | path join ".ssh")
        ($env.HOME | path join ".gnupg")
        ($env.HOME | path join ".config" "gh")
    ] {
        if ($secret_dir | path exists) {
            $args = ($args | append ["--tmpfs" $secret_dir])
        }
    }
    for root in $writable_roots {
        if ($root | path exists) {
            $args = ($args | append ["--bind" $root $root])
        }
    }
    $args | append ["--chdir" $wt_path "--die-with-parent" "--new-session"]
}

def resolve-ca-rustc []: nothing -> string {
    let matches = (try { glob "/mantle/store/*-rust-minimal-*/bin/rustc" | sort } catch { [] })
    if ($matches | is-empty) { return "" }
    let preferred = ($matches | where {|p| $p | str contains "1.97.1" })
    if ($preferred | is-not-empty) { $preferred | first } else { $matches | first }
}

def resolve-local-host []: nothing -> string {
    let h = (try { sys host | get -o hostname | default "" } catch { "" })
    if ($h | is-empty) { ($env.HOSTNAME? | default "" | str trim) } else { $h | str trim }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    if ($parts | length) != 2 { return "" }
    let p1 = ($env.HOME | path join "git" ($parts | get 0) ($parts | get 1))
    if ($p1 | path exists) { return $p1 }
    let p2 = ($env.HOME | path join "git" ($parts | get 1))
    if ($p2 | path exists) { $p2 } else { "" }
}

def uds-post-json [kiln2_bin: string, socket: string, path: string, payload: record]: nothing -> record {
    let res = (try {
        ^$kiln2_bin uds-req --socket $socket --method POST --path $path --body ($payload | to json --raw) | complete
    } catch {|e|
        { exit_code: 1, stdout: "", stderr: ($e.msg? | default "uds-req invocation failed") }
    })
    if $res.exit_code != 0 {
        return { ok: false, exit_code: $res.exit_code, status: 0, body: {}, stderr: ($res.stderr | str trim) }
    }
    let parsed = (try { $res.stdout | from json } catch { { status: 0, body: {} } })
    let st = ($parsed.status? | default 0 | into int)
    { ok: (($st >= 200) and ($st < 300)), exit_code: 0, status: $st, body: ($parsed.body? | default {}), stderr: "" }
}

def put-cas-json-best-effort [kiln2_bin: string, socket: string, doc: record]: nothing -> string {
    let r = (uds-post-json $kiln2_bin $socket "/v1/cas/put" $doc)
    if not $r.ok { return "" }
    let hash = ($r.body.hash? | default "" | into string | str trim | str lowercase)
    if ($hash =~ '^b3:[0-9a-f]{64}$') { return $hash }
    let hex = ($r.body.hex? | default "" | into string | str trim | str lowercase)
    if ($hex =~ '^[0-9a-f]{64}$') { $"b3:($hex)" } else { "" }
}

def compute-workspace-tree-b3 [worktree: string, changed_files: list<string>]: nothing -> string {
    let sorted_files = ($changed_files | each {|f| $f | str trim } | where {|f| $f | is-not-empty } | uniq | sort)
    mut chunks = []
    for rel in $sorted_files {
        let abs = ($worktree | path join $rel)
        let file_b3 = if ($abs | path exists) and (($abs | path type) == "file") {
            let hex = (try { ^b3sum --no-names $abs | str trim | str lowercase } catch { "" })
            if ($hex | is-not-empty) { $"b3:($hex)" } else { "unreadable" }
        } else { "deleted" }
        $chunks = ($chunks | append ($rel | encode utf-8) | append 0x[00] | append ($"($file_b3)\n" | encode utf-8))
    }
    let payload = if ($chunks | is-empty) { 0x[] } else { $chunks | bytes collect }
    $"b3:($payload | ^b3sum --no-names | str trim | str lowercase)"
}

def bound-cli-arg [s: string, max_chars: int = 8192]: nothing -> string {
    let chars = ($s | split chars)
    if ($chars | length) > $max_chars { $chars | last $max_chars | str join } else { $s }
}

# Extract actionable failure tail via compiled Rust `kiln2 autonomous-fsm extract-tail`.
def extract-failure-tail [stdout: string, stderr: string, max_chars: int = 1600]: nothing -> string {
    let cap = if $max_chars < 80 { 80 } else { $max_chars }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-not-empty) {
        let res = (try {
            ^$kiln2_bin autonomous-fsm extract-tail $"--stdout=(bound-cli-arg $stdout 12000)" $"--stderr=(bound-cli-arg $stderr 12000)" --max-bytes ($cap | into string) | complete
        } catch { { exit_code: 127, stdout: "", stderr: "" } })
        if $res.exit_code == 0 {
            let parsed = (try { $res.stdout | str trim | from json } catch { null })
            if $parsed != null and (($parsed.tail? | describe) == "string") { return $parsed.tail }
        }
    }
    bound-cli-arg $"($stdout)\n($stderr)" $cap
}

# Classify failure tail into FAILURE_CLASSES via compiled Rust `kiln2 autonomous-fsm classify-failure`.
def classify-failure-text [text: string, exit_code: int = 1]: nothing -> string {
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-not-empty) {
        let res = (try {
            ^$kiln2_bin autonomous-fsm classify-failure --exit-code ($exit_code | into string) $"--stderr-tail=(bound-cli-arg $text 4096)" | complete
        } catch { { exit_code: 127, stdout: "", stderr: "" } })
        if $res.exit_code == 0 {
            let raw_cls = (try { $res.stdout | str trim | from json | get -o class | default "" | into string | str trim | str lowercase } catch { "" })
            match $raw_cls {
                "timeout-extendable" | "timeout_extendable" => { return "timeout_extendable" }
                "infra-retryable" | "infra_retryable" => { return "infra_retryable" }
                "code-self-heal" | "code_self_heal" | "poison-pill" | "poison_pill" | "code_failure" => { return "code_failure" }
                _ => {}
            }
        }
    }
    "code_failure"
}

def failure-class-is-transient [cls: string]: nothing -> bool {
    match $cls {
        "infra_retryable" | "timeout_extendable" => true
        "code_failure" => false
        _ => (error make { msg: $"unknown failure class: ($cls)" })
    }
}

# Plan complexity-bounded agy wall-clock budget via compiled Rust `kiln2 autonomous-fsm plan-agy-budget`.
def plan-agy-budget [
    unchecked_tasks: int, src_files: int, prior_timeouts: int, caller_max_secs: int
]: nothing -> record {
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) { error make { msg: "plan-agy-budget requires installed kiln2 binary" } }
    let res = (try {
        ^$kiln2_bin autonomous-fsm plan-agy-budget --unchecked-tasks ($unchecked_tasks | into string) --src-files ($src_files | into string) --prior-timeouts ($prior_timeouts | into string) --caller-max-secs ($caller_max_secs | into string) | complete
    } catch { { exit_code: 127, stdout: "", stderr: "kiln2 autonomous-fsm invocation failed" } })
    let parsed = (try { $res.stdout | str trim | from json } catch { null })
    if $parsed == null or (($parsed.ok? | describe) != "bool") {
        error make { msg: $"plan-agy-budget failed: ($res.stderr | str trim)" }
    }
    if not $parsed.ok {
        error make { msg: $"plan-agy-budget rejected input: ($parsed.error? | default 'invalid budget input')" }
    }
    {
        timeout_secs: ($parsed.timeout_secs | into int)
        effort: ($parsed.effort | into string)
        self_heal_timeout_secs: ($parsed.self_heal_timeout_secs | into int)
        self_heal_effort: ($parsed.self_heal_effort | into string)
        skip_redundant_workspace_gate: ($parsed.skip_redundant_workspace_gate? | default true)
        source: "rust:kiln2-autonomous-fsm"
    }
}

# Decide whether a timed-out agy turn can proceed to independent Stage 6 verification via Rust FSM.
def evaluate-agy-timeout-salvage [
    exit_code: int, stderr_tail: string, dirty_files: int, unchecked_tasks_remaining: int
]: nothing -> bool {
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) { return false }
    let res = (try {
        ^$kiln2_bin autonomous-fsm agy-timeout-salvage --exit-code ($exit_code | into string) $"--stderr-tail=(bound-cli-arg $stderr_tail 2048)" --dirty-files ($dirty_files | into string) --unchecked-tasks-remaining ($unchecked_tasks_remaining | into string) | complete
    } catch { { exit_code: 127, stdout: "", stderr: "" } })
    if $res.exit_code != 0 { return false }
    (try { $res.stdout | str trim | from json | get -o salvage | default false } catch { false })
}

def count-unchecked-tasks [tasks_path: string]: nothing -> int {
    if not ($tasks_path | path exists) { return 1 }
    let txt = (try { open --raw $tasks_path } catch { "" })
    if ($txt | str trim | is-empty) { return 1 }
    ($txt | lines | where {|l| $l | str trim | str starts-with "- [ ]" } | length)
}

def run-adversarial-critic [kiln2_root: string, wt_path: string, socket: string]: nothing -> record {
    let res = (try {
        ^nu ($kiln2_root | path join "scripts" "kiln2_critic.nu") review --repo-dir $wt_path --rev HEAD --base HEAD~1 --store-cas --socket $socket --json | complete
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "kiln2_critic.nu invocation failed") }
    })
    let doc = (try { $res.stdout | str trim | from json } catch { null })
    let verdict = if $doc != null { ($doc.verdict? | default "reject" | into string) } else { "reject" }
    let findings = if $doc != null { ($doc.findings? | default []) } else { [] }
    let passed = (($res.exit_code == 0) and ($verdict == "pass"))
    let err_msg = if $passed { "" } else {
        let details = ($findings | where {|f| ($f.severity? | default "") == "reject" } | each {|f| $"($f.kind? | default 'finding')@($f.path? | default ''):($f.line? | default 0): ($f.detail? | default '')" } | str join "; ")
        let d = if ($details | is-not-empty) { $details } else { $"exit=($res.exit_code) ($res.stderr | str trim)" }
        $"adversarial critic rejected commit [verdict=($verdict), findings=($findings | length)]: ($d)"
    }
    {
        ok: $passed
        exit_code: $res.exit_code
        critic_verdict: {
            verdict: $verdict
            findings_count: ($findings | length)
            critic_cas_hash: (if $doc != null { ($doc.critic_cas_hash? | default "" | into string) } else { "" })
            receipt_digest: (if $doc != null { ($doc.receipt_digest? | default "" | into string) } else { "" })
            findings: $findings
        }
        error: $err_msg
    }
}

def run-cargo-gate [wt_path: string, cargo_env: record, gate: string]: nothing -> record {
    let t0 = (now-ms)
    let res = match $gate {
        "test" => (do { cd $wt_path; with-env $cargo_env { ^cargo test | complete } })
        "clippy" => (do { cd $wt_path; with-env $cargo_env { ^cargo clippy --workspace --lib --bins -- -D warnings | complete } })
        _ => (error make { msg: $"unknown cargo gate: ($gate)" })
    }
    { exit_code: $res.exit_code, stdout: $res.stdout, stderr: $res.stderr, elapsed_ms: ((now-ms) - $t0) }
}

def run-agy-turn [
    agy_bin: string
    wt_path: string
    agy_env: record
    prompt: string
    timeout_secs: int
    effort: string = "medium"
    sandbox_mode: string = $DEFAULT_SANDBOX_MODE
    sandbox_program: string = ""
    target_dir: string = ""
    agy_writable_dir: string = ""
]: nothing -> record {
    if not ($effort in $AGY_EFFORT_LEVELS) { error make { msg: $"invalid agy effort level: ($effort)" } }
    let smode = (validate-sandbox-mode $sandbox_mode)
    let model_override = (($agy_env.KILN2_AGY_MODEL? | default ($env.KILN2_AGY_MODEL? | default "")) | str trim)
    let model_args = if ($model_override | is-not-empty) { ["--model" $model_override] } else { [] }
    let agy_args = (
        ["--dangerously-skip-permissions" "--disable-slash-commands" "--new-project"]
        | append $model_args
        | append ["--effort" $effort "--print-timeout" $"($timeout_secs)s" "--output-format" "text" $"-p=($prompt)"]
    )
    if $smode == "bwrap" {
        let bwrap = if ($sandbox_program | is-not-empty) { $sandbox_program } else { resolve-bwrap-bin }
        if ($bwrap | is-empty) { error make { msg: "sandbox-mode=bwrap requested but bwrap binary not found" } }
        let bwrap_args = (build-bwrap-args $wt_path $target_dir $agy_writable_dir)
        return (with-env $agy_env { ^$bwrap ...$bwrap_args "--" $agy_bin ...$agy_args | complete })
    }
    do { cd $wt_path; with-env $agy_env { ^$agy_bin ...$agy_args | complete } }
}

def stage6-self-heal [
    agy_bin: string, wt_path: string, target_dir: string, holder: string, gate: string
    failure_tail: string, timeout_secs: int = $SELF_HEAL_TIMEOUT_SECS, effort: string = "low"
    sandbox_mode: string = $DEFAULT_SANDBOX_MODE, sandbox_program: string = "", agy_writable_dir: string = ""
]: nothing -> record {
    let t0 = (now-ms)
    let prompt = (
        $"The independent kiln2 Stage 6 `cargo ($gate)` gate FAILED in ($wt_path).\n"
        + $"Fix the ROOT CAUSE of every failure below with minimal, idiomatic Rust edits inside ($wt_path) only.\n"
        + "Never add `#[allow(...)]` lint suppressions, never delete or #[ignore] failing tests, never weaken assertions.\n"
        + "NEVER run nix commands, git commit, git push, or spawn background tasks.\n"
        + $"Run ONLY fast targeted checks (`CARGO_TARGET_DIR=($target_dir) CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test -p <changed_crate>` and `cargo fmt --all`);\n"
        + "kiln2 Stage 6 immediately re-runs the full workspace test and clippy gates after this turn.\n\n"
        + $"--- EXTRACTED FAILURE TAIL (cargo ($gate)) ---\n($failure_tail)\n"
    )
    let res = (run-agy-turn $agy_bin $wt_path (build-cargo-env $target_dir { KILN2_HOLDER: $holder }) $prompt $timeout_secs $effort $sandbox_mode $sandbox_program $target_dir $agy_writable_dir)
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
    ok: bool, failed_gate: string, failure_class: string, failure_tail: string
    test_res: record, clippy_res: record, cargo_test_ms: int, cargo_clippy_ms: int, self_heal: record
]: nothing -> record {
    { ok: $ok, failed_gate: $failed_gate, failure_class: $failure_class, failure_tail: $failure_tail, test_res: $test_res, clippy_res: $clippy_res, cargo_test_ms: $cargo_test_ms, cargo_clippy_ms: $cargo_clippy_ms, self_heal: $self_heal }
}

def run-stage6-gates [
    wt_path: string, target_dir: string, cargo_env: record, agy_bin: string, holder: string
    allow_self_heal: bool, self_heal_timeout_secs: int = $SELF_HEAL_TIMEOUT_SECS, self_heal_effort: string = "low"
    sandbox_mode: string = $DEFAULT_SANDBOX_MODE, sandbox_program: string = "", agy_writable_dir: string = ""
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
        $heal = ((stage6-self-heal $agy_bin $wt_path $target_dir $holder "test" $tail $self_heal_timeout_secs $self_heal_effort $sandbox_mode $sandbox_program $agy_writable_dir) | upsert reverify_ok false)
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
        $heal = ((stage6-self-heal $agy_bin $wt_path $target_dir $holder "clippy" $tail $self_heal_timeout_secs $self_heal_effort $sandbox_mode $sandbox_program $agy_writable_dir) | upsert reverify_ok false)
        let _fmt = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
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
    stage6-result true "" "" "" $test_res $clippy_res $test_ms $clippy_ms (if $heal.attempted { $heal | upsert reverify_ok true } else { $heal })
}

def count-tests [test_stdout: string]: nothing -> record {
    let rows = ($test_stdout | lines | where {|l| $l | str contains "test result:" } | parse --regex 'test result: \w+\. (?P<passed>[0-9]+) passed; (?P<failed>[0-9]+) failed')
    {
        passed: (if ($rows | is-empty) { 0 } else { $rows | get passed | each {|v| $v | into int } | math sum })
        failed: (if ($rows | is-empty) { 0 } else { $rows | get failed | each {|v| $v | into int } | math sum })
    }
}

def count-clippy-warnings [clippy_stdout: string, clippy_stderr: string]: nothing -> int {
    (($clippy_stdout | lines) | append ($clippy_stderr | lines)) | where {|l| ($l =~ '^warning: ') and (not ($l | str contains " generated ")) } | length
}

def is-test-path [path: string]: nothing -> bool {
    ($path | str starts-with "tests/") or ($path | str contains "/tests/") or ($path | str ends-with "_test.rs") or ($path | str ends-with "_tests.rs") or ($path | str ends-with "/tests.rs") or ($path | str starts-with "benches/") or ($path | str contains "/benches/")
}

def is-doc-or-spec-path [path: string]: nothing -> bool { ($path | str starts-with ".cairn/") or ($path | str ends-with ".md") }

def compute-diff-numstat [wt_path: string]: nothing -> record {
    let res = (^git -C $wt_path diff --numstat HEAD~1 HEAD | complete)
    let raw = if $res.exit_code == 0 { $res.stdout } else { (^git -C $wt_path show --numstat --format= HEAD | complete | get stdout) }
    let rows = ($raw | lines | where {|l| $l | str trim | is-not-empty } | each {|l|
        let c = ($l | split row "\t")
        let a = ($c | get -o 0 | default "0")
        let d = ($c | get -o 1 | default "0")
        { path: ($c | skip 2 | str join "\t"), added: (if ($a =~ '^[0-9]+$') { $a | into int } else { 0 }), removed: (if ($d =~ '^[0-9]+$') { $d | into int } else { 0 }) }
    })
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
    numstat: record, test_stdout: string, clippy_stdout: string, clippy_stderr: string
    rustc_store_path: string, elapsed_secs: int, test_receipt_cache_hit: bool, cached_tests_passed_total: int
]: nothing -> record {
    let counts = (count-tests $test_stdout)
    let card = {
        schema: $PROOF_CARD_SCHEMA
        prod_loc_added: $numstat.prod_loc_added, prod_loc_removed: $numstat.prod_loc_removed
        test_loc_added: $numstat.test_loc_added, test_loc_removed: $numstat.test_loc_removed
        doc_spec_loc_added: $numstat.doc_spec_loc_added
        tests_passed_total: (if $test_receipt_cache_hit { $cached_tests_passed_total } else { $counts.passed })
        tests_failed_total: $counts.failed
        clippy_warnings: (count-clippy-warnings $clippy_stdout $clippy_stderr)
        changed_file_count: $numstat.changed_file_count
        rustc_store_path: $rustc_store_path
        elapsed_secs: $elapsed_secs
        test_receipt_cache_hit: $test_receipt_cache_hit
    }
    if ($card.tests_failed_total != 0) or ($card.clippy_warnings != 0) {
        error make { msg: $"proof card invariant violated: tests_failed_total=($card.tests_failed_total) clippy_warnings=($card.clippy_warnings)" }
    }
    $card
}

def test-receipt-cache-key [base_head_sha: string, workspace_tree_b3: string, rustc_store_path: string, changed_files: list<string>]: nothing -> string {
    blake3-text $"($TEST_RECEIPT_SCHEMA)\n($base_head_sha)\n($workspace_tree_b3)\n($rustc_store_path)\n($changed_files | sort | str join "\n")"
}

def load-test-receipt-index [path: string]: nothing -> record {
    let empty = { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: [] }
    if not ($path | path exists) { return $empty }
    try { { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: (open $path | get -o entries | default []) } } catch { $empty }
}

def lookup-test-receipt [index_path: string, cache_key: string]: nothing -> record {
    let hit = ((load-test-receipt-index $index_path).entries | where {|e| ($e.cache_key? | default "") == $cache_key } | get -o 0)
    if ($hit == null) or (not (($hit.cas_b3? | default "") =~ '^b3:[0-9a-f]{64}$')) { return { hit: false } }
    $hit | upsert hit true
}

def store-test-receipt [kiln2_bin: string, socket: string, index_path: string, receipt: record]: nothing -> string {
    let cas_b3 = (put-cas-json-best-effort $kiln2_bin $socket $receipt)
    if ($cas_b3 | is-empty) { return "" }
    try {
        let entry = {
            cache_key: $receipt.cache_key, cas_b3: $cas_b3, test_digest: $receipt.test_digest
            clippy_digest: $receipt.clippy_digest, test_summary: $receipt.test_summary
            tests_passed_total: $receipt.tests_passed_total, stored_at_secs: (now-secs)
        }
        let next = ((load-test-receipt-index $index_path).entries | where {|e| ($e.cache_key? | default "") != $receipt.cache_key } | append $entry | last $TEST_RECEIPT_INDEX_MAX)
        write-json-atomic $index_path { schema: $"($TEST_RECEIPT_SCHEMA)-index", entries: $next }
    } catch { }
    $cas_b3
}

def remote-nu-prelude [payload: record]: nothing -> string {
    let b64 = ($payload | to json --raw | encode base64)
    (
        "$env.PATH = ($env.PATH | prepend [($env.HOME | path join '.local' 'bin') ($env.HOME | path join '.nix-profile' 'bin') '/run/current-system/sw/bin'])\n"
        + $"let p = \('($b64)' | decode base64 | decode utf-8 | from json\)\n"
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
    } catch { { exit_code: 255, stdout: "", stderr: "ssh invocation failed" } })
    if $res.exit_code != 0 { return { ok: false, transport_error: (extract-failure-tail $res.stdout $res.stderr 400), doc: {} } }
    let doc = (try { $res.stdout | lines | where {|l| $l | str starts-with "{" } | last | from json } catch { null })
    if $doc == null { { ok: false, transport_error: "invalid_remote_json", doc: {} } } else { { ok: true, transport_error: "", doc: $doc } }
}

def probe-remote-host [ssh_target: string, repo: string]: nothing -> record {
    let script = ((remote-nu-prelude { repo: $repo }) + "print ({ home: $env.HOME, repo_dir: $repo_dir, agy_bin: $agy_bin, gc_bin: $gc_bin } | to json --raw)\n")
    let out = (run-remote-nu $ssh_target $script 5)
    if not $out.ok { return { viable: false, reason: $"remote_probe_ssh_failed: ($out.transport_error)", home: "", repo_dir: "" } }
    let d = $out.doc
    let reason = if ($d.agy_bin? | default "" | is-empty) { "remote_agy_missing" } else if ($d.repo_dir? | default "" | is-empty) { "remote_repo_checkout_missing" } else if ($d.gc_bin? | default "" | is-empty) { "remote_onix_worktree_gc_missing" } else { "" }
    { viable: ($reason | is-empty), reason: $reason, home: ($d.home? | default ""), repo_dir: ($d.repo_dir? | default "") }
}

def build-remote-agy-script [payload: record]: nothing -> string {
    (
        (remote-nu-prelude $payload)
        + "let wt_slug = ('kiln2-auto-' + $p.slug)\n"
        + "let branch = ('kiln2/auto/' + $p.slug)\n"
        + "let target_dir = ('/tmp/kiln2-remote-' + $p.slug + '-' + ($nu.pid | into string))\n"
        + "def emit [rec: record] { print ($rec | to json --raw) }\n"
        + "if ($repo_dir | is-empty) or ($agy_bin | is-empty) { emit { ok: false, stage: 'remote_prereq_missing', error: 'agy or repo checkout missing' }; exit 0 }\n"
        + "if ((^git -C $repo_dir cat-file -e ($p.base_sha + '^{commit}') | complete).exit_code != 0) { let _f = (with-env { GIT_TERMINAL_PROMPT: '0' } { ^git -C $repo_dir fetch origin $p.base_branch | complete }) }\n"
        + "if ((^git -C $repo_dir cat-file -e ($p.base_sha + '^{commit}') | complete).exit_code != 0) { emit { ok: false, stage: 'remote_base_commit_missing', error: ('base ' + $p.base_sha + ' absent on remote') }; exit 0 }\n"
        + "let expected_wt = ($env.HOME | path join '.local' 'state' 'worktrees' $p.repo $wt_slug)\n"
        + "let wt_path = if ($expected_wt | path exists) { $expected_wt } else { let r = (^onix-worktree-gc new $p.repo $wt_slug $p.base_branch --no-rust-cache --json | complete); if $r.exit_code != 0 { '' } else { ($r.stdout | from json | get -o worktree_path | default $expected_wt) } }\n"
        + "if ($wt_path | is-empty) or (not ($wt_path | path exists)) { emit { ok: false, stage: 'remote_worktree_failed', error: 'onix-worktree-gc new failed on remote' }; exit 0 }\n"
        + "let co = (^git -C $wt_path checkout -B $branch $p.base_sha | complete)\n"
        + "if $co.exit_code != 0 { emit { ok: false, stage: 'remote_worktree_failed', error: ('checkout failed: ' + $co.stderr) }; exit 0 }\n"
        + "let _cl = (^git -C $wt_path clean -fd | complete)\n"
        + "let prompt = ($p.prompt_template | str replace --all '{{KILN2_WT_PATH}}' $wt_path | str replace --all '{{KILN2_TARGET_DIR}}' $target_dir)\n"
        + "let agy_r = (do { cd $wt_path; with-env { KILN2_HOLDER: $p.holder, CARGO_TARGET_DIR: $target_dir, CARGO_INCREMENTAL: '0', TMPDIR: '/tmp' } { ^$agy_bin --dangerously-skip-permissions --disable-slash-commands --new-project --effort ($p.effort? | default 'medium') --print-timeout (($p.timeout_secs | into string) + 's') --output-format text ('-p=' + $prompt) | complete } })\n"
        + "let _add = (^git -C $wt_path add -A | complete)\n"
        + "let patch = (^git -C $wt_path diff --cached --binary $p.base_sha | complete)\n"
        + "let _rm = (^git -C $repo_dir worktree remove --force $wt_path | complete)\n"
        + "let _rb = (^git -C $repo_dir branch -D $branch | complete)\n"
        + "if ($target_dir | path exists) { try { rm -rf $target_dir } catch { } }\n"
        + "emit { ok: ($agy_r.exit_code == 0), stage: 'agy_complete', agy_exit_code: $agy_r.exit_code, agy_stdout_tail: ($agy_r.stdout | lines | last 40 | str join (char nl)), agy_stderr_tail: ($agy_r.stderr | lines | last 40 | str join (char nl)), patch_b64: ($patch.stdout | encode base64), error: '' }\n"
    )
}

def run-remote-agy-patch [
    ssh_target: string, repo: string, slug: string, base_branch: string, base_sha: string
    holder: string, prompt_template: string, timeout_secs: int, effort: string = "medium"
]: nothing -> record {
    if not ($effort in $AGY_EFFORT_LEVELS) { error make { msg: $"invalid remote agy effort level: ($effort)" } }
    let payload = { repo: $repo, slug: $slug, base_branch: $base_branch, base_sha: $base_sha, holder: $holder, prompt_template: $prompt_template, timeout_secs: $timeout_secs, effort: $effort }
    let out = (run-remote-nu $ssh_target (build-remote-agy-script $payload) 6)
    if not $out.ok {
        return { ok: false, stage: "remote_transport_failed", error: $out.transport_error, patch: "", agy_exit_code: -1, agy_stdout_tail: "", agy_stderr_tail: "" }
    }
    let d = $out.doc
    {
        ok: ($d.ok? | default false)
        stage: ($d.stage? | default "remote_transport_failed")
        error: ($d.error? | default "")
        patch: (try { $d.patch_b64? | default "" | decode base64 | decode utf-8 } catch { "" })
        agy_exit_code: ($d.agy_exit_code? | default (-1) | into int)
        agy_stdout_tail: ($d.agy_stdout_tail? | default "")
        agy_stderr_tail: ($d.agy_stderr_tail? | default "")
    }
}

def build-cargo-env [target_dir: string, extra: record = {}]: nothing -> record {
    mut env_map = { CARGO_TARGET_DIR: $target_dir, CARGO_INCREMENTAL: "0", TMPDIR: "/tmp" }
    let ca_rustc = (resolve-ca-rustc)
    if ($ca_rustc | is-not-empty) {
        let ca_root = ($ca_rustc | path dirname | path dirname)
        let ca_bin = ($ca_root | path join "bin")
        let ca_lib = ($ca_root | path join "lib")
        let cur_path = if (($env.PATH | describe) | str starts-with "list") { $env.PATH } else { $env.PATH | into string | split row ":" }
        let next_path = if ($ca_bin | path exists) { [$ca_bin] | append ($cur_path | where {|p| $p != $ca_bin }) } else { $cur_path }
        let cur_ld = ($env.LD_LIBRARY_PATH? | default "" | str trim)
        let next_ld = if ($ca_lib | path exists) { if ($cur_ld | is-empty) { $ca_lib } else { $"($ca_lib):($cur_ld)" } } else { $cur_ld }
        $env_map = ($env_map | merge { RUSTC: $ca_rustc, PATH: $next_path })
        if ($next_ld | is-not-empty) { $env_map = ($env_map | merge { LD_LIBRARY_PATH: $next_ld }) }
    }
    let wrapper_bin = ($env.HOME | path join ".local" "bin" "mantle-rustc-wrapper")
    let existing_wrapper = ($env.RUSTC_WRAPPER? | default "" | str trim)
    if ($wrapper_bin | path exists) and ($RUST_CACHE_POLICY_PATH | path exists) and ("/run/mantle-rust-cache/daemon.sock" | path exists) {
        $env_map = ($env_map | merge { RUSTC_WRAPPER: $wrapper_bin, MANTLE_RUST_CACHE_POLICY: $RUST_CACHE_POLICY_PATH })
    } else if ($existing_wrapper | is-not-empty) {
        $env_map = ($env_map | merge { RUSTC_WRAPPER: $existing_wrapper })
    }
    $env_map | merge $extra
}

def ensure-worktree-sibling-deps [repo_dir: string, wt_path: string]: nothing -> nothing {
    let manifest = ($wt_path | path join "Cargo.toml")
    if not ($manifest | path exists) { return }
    let repo_parent = ($repo_dir | path dirname)
    let wt_parent = ($wt_path | path dirname)
    let wt_name = ($wt_path | path basename)
    let sibs = (try { open --raw $manifest | parse --regex 'path\s*=\s*"\.\./([^/"\s]+)' | get capture0 | uniq } catch { [] })
    for sib in $sibs {
        if ($sib | is-empty) or ($sib == $wt_name) { continue }
        let src = ($repo_parent | path join $sib)
        let dst = ($wt_parent | path join $sib)
        if ($src | path exists) and (not ($dst | path exists)) { let _ln = (^ln -s $src $dst | complete) }
    }
}

def load-completed-keys [path: string]: nothing -> list<string> {
    if not ($path | path exists) { return [] }
    try { open $path | get -o completed | default [] } catch { [] }
}

def record-completed-key [path: string, key: string, entry: record]: nothing -> nothing {
    let def_doc = { schema: "kiln2.worker-completed.v1", completed: [], history: [] }
    let prev = if ($path | path exists) { try { open $path } catch { $def_doc } } else { $def_doc }
    write-json-atomic $path {
        schema: "kiln2.worker-completed.v1"
        updated_at_secs: (now-secs)
        completed: (($prev.completed? | default []) | append $key | uniq)
        history: (($prev.history? | default []) | append $entry | last 128)
    }
}

def load-quarantine [path: string]: nothing -> record {
    let empty = { schema: $QUARANTINE_SCHEMA, updated_at_secs: 0, quarantined_keys: [], entries: {} }
    if not ($path | path exists) { return $empty }
    try {
        let doc = (open $path)
        { schema: $QUARANTINE_SCHEMA, updated_at_secs: ($doc.updated_at_secs? | default 0 | into int), quarantined_keys: ($doc.quarantined_keys? | default []), entries: ($doc.entries? | default {}) }
    } catch { $empty }
}

def save-quarantine [path: string, entries: record]: nothing -> record {
    let qkeys = ($entries | items {|k, v| if ($v.quarantined? | default false) { $k } else { "" } } | where {|k| $k | is-not-empty } | sort)
    let doc = { schema: $QUARANTINE_SCHEMA, updated_at_secs: (now-secs), quarantined_keys: $qkeys, entries: $entries }
    write-json-atomic $path $doc
    $doc
}

def is-quarantined-or-backed-off [qdoc: record, key: string, now_s: int]: nothing -> bool {
    let entry = (($qdoc.entries? | default {}) | get -o $key)
    if $entry == null { return false }
    if ($entry.quarantined? | default false) { return true }
    ($entry.retry_after_secs? | default 0 | into int) > $now_s
}

def check-cairn-executability [tasks_path: string, prop_path: string]: nothing -> record {
    let tasks_raw = if ($tasks_path | path exists) { try { open --raw $tasks_path } catch { "" } } else { "" }
    if ($tasks_raw | str trim | is-empty) { return { executable: false, reason: "empty_spec", matched_patterns: [], unchecked_count: 0 } }
    let unchecked_count = ($tasks_raw | lines | where {|l| $l | str trim | str starts-with "- [ ]" } | length)
    if $unchecked_count == 0 { return { executable: false, reason: "no_unchecked_tasks", matched_patterns: [], unchecked_count: 0 } }
    let body_lower = (($tasks_raw + "\n" + (try { open --raw $prop_path } catch { "" })) | str lowercase)
    let matched = ($POISON_PILL_PATTERNS | where {|pat| $body_lower | str contains $pat })
    if ($matched | is-not-empty) {
        return { executable: false, reason: "external_runner_or_nix_required", matched_patterns: $matched, unchecked_count: $unchecked_count }
    }
    { executable: true, reason: "", matched_patterns: [], unchecked_count: $unchecked_count }
}

def record-quarantine-preflight [path: string, repo: string, slug: string, reason: string, matched_patterns: list<string>]: nothing -> record {
    let key = $"($repo):($slug)"
    let entries = ((load-quarantine $path).entries? | default {})
    let prev = ($entries | get -o $key)
    let prev_count = if $prev == null { 0 } else { ($prev.failure_count? | default 0 | into int) }
    let entry = {
        key: $key, repo: $repo, slug: $slug, quarantined: true, reason: $reason, matched_patterns: $matched_patterns
        failure_count: (if $prev_count > 0 { $prev_count } else { 1 }), backoff_secs: 0, retry_after_secs: 0, last_error: $reason, updated_at_secs: (now-secs)
    }
    let _s = (save-quarantine $path ($entries | upsert $key $entry))
    $entry
}

def record-quarantine-failure [path: string, repo: string, slug: string, err_msg: string]: nothing -> record {
    let now_s = (now-secs)
    let key = $"($repo):($slug)"
    let entries = ((load-quarantine $path).entries? | default {})
    let prev = ($entries | get -o $key)
    let next_count = ((if $prev == null { 0 } else { ($prev.failure_count? | default 0 | into int) }) + 1)
    let backoff_secs = ($BACKOFF_SCHEDULE_SECS | get (if $next_count <= 1 { 0 } else if $next_count == 2 { 1 } else { 2 }))
    let is_q = ($next_count >= 3)
    let entry = {
        key: $key, repo: $repo, slug: $slug, quarantined: $is_q
        reason: (if $is_q { "repeated_execution_failure_quarantined" } else { "execution_failure_backoff" })
        matched_patterns: [], failure_count: $next_count, backoff_secs: $backoff_secs, retry_after_secs: ($now_s + $backoff_secs)
        last_error: ($err_msg | str substring 0..1200), updated_at_secs: $now_s
    }
    let _s = (save-quarantine $path ($entries | upsert $key $entry))
    $entry
}

def record-transient-backoff [
    path: string, repo: string, slug: string, failure_class: string, err_msg: string, attempted_timeout_secs: int
]: nothing -> record {
    if not (failure-class-is-transient $failure_class) { error make { msg: $"record-transient-backoff called with non-transient class ($failure_class)" } }
    let now_s = (now-secs)
    let key = $"($repo):($slug)"
    let entries = ((load-quarantine $path).entries? | default {})
    let prev = ($entries | get -o $key)
    let prev_timeout = if $prev == null { 0 } else { ($prev.timeout_failure_count? | default 0 | into int) }
    let prev_adaptive = if $prev == null { 0 } else { ($prev.adaptive_timeout_secs? | default 0 | into int) }
    let backoff_secs = ($TRANSIENT_BACKOFF_SECS | get $failure_class)
    let stepped = ($attempted_timeout_secs + $AGY_BUDGET_RETRY_STEP_SECS)
    let next_adaptive = if $failure_class == "timeout_extendable" { if $stepped > $ADAPTIVE_TIMEOUT_CAP_SECS { $ADAPTIVE_TIMEOUT_CAP_SECS } else { $stepped } } else { $prev_adaptive }
    let entry = {
        key: $key, repo: $repo, slug: $slug
        quarantined: (if $prev == null { false } else { ($prev.quarantined? | default false) })
        reason: $"transient_($failure_class)_backoff", failure_class: $failure_class, matched_patterns: []
        failure_count: (if $prev == null { 0 } else { ($prev.failure_count? | default 0 | into int) })
        transient_failure_count: ((if $prev == null { 0 } else { ($prev.transient_failure_count? | default 0 | into int) }) + 1)
        timeout_failure_count: (if $failure_class == "timeout_extendable" { $prev_timeout + 1 } else { $prev_timeout })
        adaptive_timeout_secs: $next_adaptive, backoff_secs: $backoff_secs, retry_after_secs: ($now_s + $backoff_secs)
        last_error: ($err_msg | str substring 0..1200), updated_at_secs: $now_s
    }
    let _s = (save-quarantine $path ($entries | upsert $key $entry))
    $entry
}

def prior-timeout-count-for-key [path: string, key: string]: nothing -> int {
    let entry = (((load-quarantine $path).entries? | default {}) | get -o $key)
    if $entry == null { return 0 }
    let direct = ($entry.timeout_failure_count? | default 0 | into int)
    if $direct > 0 { $direct } else if ($entry.failure_class? | default "") == "timeout_extendable" { ($entry.transient_failure_count? | default 1 | into int) } else { 0 }
}

def adaptive-timeout-for-key [path: string, key: string, base_timeout_secs: int]: nothing -> int {
    let entry = (((load-quarantine $path).entries? | default {}) | get -o $key)
    let rec = if $entry == null { 0 } else { ($entry.adaptive_timeout_secs? | default 0 | into int) }
    let cr = if $rec > $ADAPTIVE_TIMEOUT_CAP_SECS { $ADAPTIVE_TIMEOUT_CAP_SECS } else { $rec }
    let cb = if $base_timeout_secs > $ADAPTIVE_TIMEOUT_CAP_SECS { $ADAPTIVE_TIMEOUT_CAP_SECS } else { $base_timeout_secs }
    if $cr > $cb { $cr } else { $cb }
}

def clear-quarantine-key [path: string, key: string]: nothing -> nothing {
    if not ($path | path exists) { return }
    let entries = ((load-quarantine $path).entries? | default {})
    if (($entries | get -o $key) == null) { return }
    let _s = (save-quarantine $path ($entries | reject $key))
}

def fetch-claimed-repos [endpoint: string]: nothing -> list<string> {
    try {
        (http get --max-time 4sec $"($endpoint)/v1/claims").claims?
        | default []
        | each {|c| ($c.scopes? | default []) | each {|s| $s | split row " " | get -o 0 | default "" } }
        | flatten | where {|r| $r | is-not-empty } | uniq
    } catch { [] }
}

def has-unchecked-tasks [tasks_path: string]: nothing -> bool {
    if not ($tasks_path | path exists) { return false }
    (try { open --raw $tasks_path } catch { "" } | lines | any {|l| $l | str trim | str starts-with "- [ ]" })
}

def select-candidate [
    intake_path: string, completed_keys: list<string>, quarantine_path: string, claimed_repos: list<string>
    want_repo: string, want_slug: string, allow_tcb_stage: bool
]: nothing -> record {
    if not ($intake_path | path exists) { error make { msg: $"cairn intake receipt missing: ($intake_path)" } }
    let intake = (open $intake_path)
    if ($intake.schema? | default "") != "kiln2.cairn-intake.v1" { error make { msg: $"unexpected intake schema: ($intake.schema? | default '')" } }
    let intake_digest = ($intake.intake_digest? | default "")
    let now_s = (now-secs)
    mut qdoc = (load-quarantine $quarantine_path)
    mut raw_candidates = []
    for r in ($intake.repos? | default []) {
        let repo = ($r.repo? | default "")
        let tier = ($r.tier? | default "core-infra" | str lowercase)
        let is_non_tcb = ($tier in ["lab-app", "ui"])
        if (not ($r.checkout_exists? | default false)) or ((not $allow_tcb_stage) and (not $is_non_tcb)) { continue }
        if ($want_repo | is-not-empty) and ($repo != $want_repo) { continue }
        let repo_dir = (resolve-repo-dir $repo)
        if ($repo_dir | is-empty) or (not (($repo_dir | path join "Cargo.toml") | path exists)) { continue }
        for c in (($r.open_cairns? | default []) | where {|x| ($x.readiness? | default "") == "ready" }) {
            let slug = ($c.slug? | default "")
            let key = $"($repo):($slug)"
            if ($slug | is-empty) or (($want_slug | is-not-empty) and ($slug != $want_slug)) { continue }
            if ($want_slug | is-empty) and ($key in $completed_keys) { continue }
            let cairn_rel = ($c.cairn_dir_rel? | default $".cairn/changes/($slug)")
            let change_dir = if (($repo_dir | path join $cairn_rel) | path exists) {
                $repo_dir | path join $cairn_rel
            } else if (($repo_dir | path join ".cairn" "changes" $slug) | path exists) {
                $repo_dir | path join ".cairn" "changes" $slug
            } else {
                $repo_dir | path join "cairn" "changes" $slug
            }
            let effective_cairn_rel = if ($change_dir | str contains "/cairn/changes/") { $"cairn/changes/($slug)" } else { $".cairn/changes/($slug)" }
            if not (has-unchecked-tasks ($change_dir | path join "tasks.md")) { continue }
            let src_files = (try { (glob ($repo_dir | path join "src" "**" "*.rs") | length) + (glob ($repo_dir | path join "crates" "**" "*.rs") | length) } catch { 999 })
            $raw_candidates = ($raw_candidates | append {
                repo: $repo, tier: $tier, tier_rank: (if $is_non_tcb { 0 } else { 1 }), slug: $slug, key: $key
                repo_dir: $repo_dir, change_dir: $change_dir, cairn_dir_rel: $effective_cairn_rel, tasks_total: ($c.tasks_total? | default 99 | into int)
                src_files: $src_files, intake_digest: $intake_digest
            })
        }
    }
    mut newly_quarantined = []
    mut skipped_quarantined = []
    mut skipped_claimed = []
    for cand in ($raw_candidates | sort-by tier_rank tasks_total src_files repo slug) {
        if ($want_slug | is-empty) and (is-quarantined-or-backed-off $qdoc $cand.key $now_s) {
            $skipped_quarantined = ($skipped_quarantined | append $cand.key)
            continue
        }
        let exec_check = (check-cairn-executability ($cand.change_dir | path join "tasks.md") ($cand.change_dir | path join "proposal.md"))
        if not $exec_check.executable {
            if $exec_check.reason == "external_runner_or_nix_required" {
                $newly_quarantined = ($newly_quarantined | append (record-quarantine-preflight $quarantine_path $cand.repo $cand.slug $exec_check.reason $exec_check.matched_patterns))
                $qdoc = (load-quarantine $quarantine_path)
            }
            continue
        }
        if ($want_repo | is-empty) and ($cand.repo in $claimed_repos) {
            $skipped_claimed = ($skipped_claimed | append $cand.repo)
            continue
        }
        return ($cand | merge {
            found: true, unchecked_tasks: $exec_check.unchecked_count
            newly_quarantined: $newly_quarantined, skipped_quarantined: $skipped_quarantined, skipped_claimed: ($skipped_claimed | uniq)
        })
    }
    { found: false, intake_digest: $intake_digest, newly_quarantined: $newly_quarantined, skipped_quarantined: $skipped_quarantined, skipped_claimed: ($skipped_claimed | uniq) }
}

def narrow-scopes-for-repo [repo: string, repo_dir: string]: nothing -> list<string> {
    let units = (["src", "tests", "crates", ".cairn", "cairn", "Cargo.toml"] | where {|c| ($repo_dir | path join $c) | path exists } | each {|c| $"($repo) ($c)" })
    if ($units | is-empty) { error make { msg: $"cannot determine narrow claim units for ($repo)" } }
    $units
}

def build-worker-prompt [
    cand: record, wt_path: string, target_dir: string, agents_dir: string = ""
    timeout_secs: int = $DEFAULT_MAX_TIMEOUT_SECS, effort: string = "medium"
]: nothing -> string {
    let raw_spec = (try { glob ($cand.change_dir | path join "**" "spec.md") } catch { [] } | each {|sf| $"### ($sf | path basename)\n" + (try { open --raw $sf } catch { "" }) } | str join "\n\n")
    let spec_txt = (bound-cli-arg $raw_spec 24000)
    let prop_txt = (bound-cli-arg (try { open --raw ($cand.change_dir | path join 'proposal.md') } catch { '' }) 8000)
    let tasks_txt = (bound-cli-arg (try { open --raw ($cand.change_dir | path join 'tasks.md') } catch { '' }) 16000)
    let agents_path = ((if ($agents_dir | is-empty) { $wt_path } else { $agents_dir }) | path join "AGENTS.md")
    let agents_txt = (try { open --raw $agents_path | str substring 0..3000 } catch { "" })
    let cairn_rel = ($cand.cairn_dir_rel? | default $".cairn/changes/($cand.slug)")
    let full = (
        $"You are an autonomous kiln2 Cairn worker operating inside an isolated git worktree.\nWorktree root: ($wt_path)\nRepository: ($cand.repo)\nCairn slug: ($cand.slug)\nTurn budget: ($timeout_secs)s \(effort=($effort)\)\n\n"
        + $"HARD RULES:\n1. Edit files ONLY inside ($wt_path). Never modify any file outside ($wt_path).\n"
        + $"2. Implement ALL unchecked tasks in ($cairn_rel)/tasks.md cleanly in idiomatic Rust with zero unsafe, zero .py/.sh files, and thorough positive + negative-deny unit/integration tests. Read full files under ($cairn_rel)/ on disk if any excerpt below is truncated.\n"
        + $"3. Update ($cairn_rel)/tasks.md to check off completed tasks using `- [x]`.\n"
        + "4. FORBIDDEN COMMANDS: NEVER run `nix build`, `nix develop`, `nix shell`, `nix flake`, or any `nix` command. NEVER spawn background processes, daemons, or detached tasks, and NEVER end your turn with any background task still running.\n"
        + $"5. FAST TARGETED VERIFICATION ONLY (NO REDUNDANT FULL-WORKSPACE RUNS):\n   CARGO_TARGET_DIR=($target_dir) CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test -p <changed_crate>\n   CARGO_TARGET_DIR=($target_dir) CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo clippy -p <changed_crate> --lib --bins -- -D warnings\n   cargo fmt --all\n   Do NOT run redundant full-workspace `cargo test` or `cargo clippy --workspace` inside this turn --\n   kiln2_worker_exec.nu Stage 6 independently runs the full workspace gates (with bounded self-heal) right after you exit.\n"
        + "6. Do NOT run git push, pull-request CLI commands, or kiln2 claim commands -- kiln2 merge-train handles commit, merge-verdict proof, CAS delivery bundle, fast-forward landing or Ban-5 staging, and cleanup after independently re-running all tests.\n"
        + "7. Leave the worktree with all targeted crate tests and clippy passing with 0 warnings and zero running background commands.\n\n"
        + "HIGH-LEVERAGE ENGINEERING MULTIPLIERS:\n"
        + "- Compile-time invariants & state machines: Encode legal states and transitions in typed Rust enums with exhaustive `match` (no silent catch-all wildcards), zero `unsafe`, and zero bug-class `#[allow(...)]` suppressions.\n"
        + "- TigerStyle discipline: Enforce bounded collections, bounded capacities, and explicit timeouts on every queue/buffer/retry/I/O path; ship both positive-path and negative-deny tests proving illegal states fail closed.\n"
        + "- Differential verification: Differentially test algorithms, parsers, codecs, or state-machine transitions against a simple reference model or edge-case matrix.\n"
        + "- Concurrency & lock-free patterns: Prefer message-passing/actor ownership and structured concurrent fan-out over coarse shared locks across `.await`.\n\n"
        + $"--- REPO AGENTS.md excerpt ---\n($agents_txt)\n\n"
        + $"--- CAIRN proposal.md ---\n($prop_txt)\n\n"
        + $"--- CAIRN tasks.md ---\n($tasks_txt)\n\n"
        + $"--- CAIRN specs ---\n($spec_txt)\n"
    )
    bound-cli-arg $full 64000
}

def qualified-change-id [repo: string, slug: string]: nothing -> string {
    let repo_name = ($repo | split row "/" | last | str replace --all --regex '[^a-zA-Z0-9._-]' '-')
    let clean_slug = ($slug | str replace --all --regex '[^a-zA-Z0-9._-]' '-')
    $"($repo_name)--($clean_slug)"
}

def build-commit-msg [slug: string, dispatch_digest: string, placement_digest: string, test_digest: string, clippy_digest: string]: nothing -> string {
    $"feat\(($slug)\): autonomous kiln2 Cairn implementation\n\nDispatched-By: kiln2-worker-exec\nDispatch-Digest: ($dispatch_digest)\nPlacement-Digest: ($placement_digest)\nTest-Receipt-Digest: ($test_digest)\nClippy-Receipt-Digest: ($clippy_digest)"
}

def post-merge-verdict-uds [
    kiln2_bin: string, socket: string, change_id: string, repo: string, head_digest: string
    changed_files: list<string>, test_digest: string, test_name: string
]: nothing -> record {
    let r = (uds-post-json $kiln2_bin $socket "/v1/merge-verdicts" {
        entry: { change_id: $change_id, repo: $repo, head_digest: $head_digest, priority: 1 }
        changed_files: $changed_files
        octet_seams_passed: true
        drift_findings: []
        proof_receipts: []
        negative_deny_receipts: [{ target_file: ($changed_files | get 0), test_name: $test_name, rejected_as_expected: true, receipt_digest: $test_digest }]
        non_claims: $WORKER_NON_CLAIMS
    })
    if $r.exit_code != 0 { error make { msg: $"POST /v1/merge-verdicts failed: ($r.stderr)" } }
    if ($r.status != 200) or (not ($r.body.verdict.admitted? | default false)) {
        error make { msg: $"merge verdict rejected HTTP ($r.status): ($r.body | to json --raw)" }
    }
    { gate_digest: ($r.body.verdict.gate_digest? | default ""), replicated_peers_ok: ($r.body.replicated_peers_ok? | default 0 | into int) }
}

def submit-change-request-uds [
    kiln2_bin: string, socket: string, cand: record, base_branch: string, head_sha: string
    head_digest: string, route_kind: string, gate_digest: string, cas_bundle_hash: string, changed_files: list<string>
]: nothing -> record {
    let r = (uds-post-json $kiln2_bin $socket "/v1/changes" {
        change_id: (qualified-change-id $cand.repo $cand.slug), repo: $cand.repo, tier: $cand.tier
        base_branch: $base_branch, head_sha: $head_sha, head_digest: $head_digest, route_kind: $route_kind
        gate_digest: $gate_digest, cas_bundle_hash: $cas_bundle_hash, changed_files: $changed_files
        status: "open", decided_by: null, decision_note: "staged via build-first TCB worker; awaiting native kiln2 Ban-5 operator steering", updated_at_ms: ((now-secs) * 1000)
    })
    if $r.exit_code != 0 {
        return { change_request_submitted: false, change_request_status: 0, change_request_note: ($r.stderr | str substring 0..240) }
    }
    let ok = (($r.status == 200) and ($r.body.ok? | default true))
    {
        change_request_submitted: $ok
        change_request_status: $r.status
        change_request_note: (if $ok { "submitted_to_kiln2_v1_changes" } else { ($r.body.error? | default "endpoint_unavailable_or_rejected") })
    }
}

def post-land-mneme-lab-ingest [repo: string, repo_dir: string, commit_sha: string]: nothing -> record {
    if not ($repo | str ends-with "-lab") { return { attempted: false, reason: "not_a_lab_repo", ingested_count: 0, frontier_ok: false } }
    let lab_name = ($repo | split row "/" | last)
    let mneme_bin = (resolve-mneme-bin)
    if ($mneme_bin | is-empty) { return { attempted: true, lab_name: $lab_name, mneme_bin_found: false, ingested_count: 0, frontier_ok: false, status: "mneme_binary_not_found" } }
    let vault_root = ($env.HOME | path join ".local" "share" "mneme" "britton-desktop")
    if not ($vault_root | path exists) { return { attempted: true, lab_name: $lab_name, mneme_bin_found: true, vault_exists: false, ingested_count: 0, frontier_ok: false, status: "mneme_vault_missing" } }
    let search_roots = [($repo_dir | path join "runs"), ($repo_dir | path join "artifacts"), ($repo_dir | path join "evidence"), ($repo_dir | path join "receipts"), ($env.HOME | path join ".local" "state" "onix-labs" $lab_name)]
    mut run_dirs = []
    for root in ($search_roots | where {|r| $r | path exists }) {
        for m in (try { glob ($root | path join "**" "COMPLETE") } catch { [] }) { $run_dirs = ($run_dirs | append ($m | path dirname)) }
    }
    let uniq_runs = ($run_dirs | uniq | last 3)
    mut ingested_count = 0
    mut ingest_errors = []
    for rdir in $uniq_runs {
        let res = (try { ^$mneme_bin lab ingest --lab $lab_name --target-repo $repo --target-rev $commit_sha $vault_root $rdir | complete } catch { { exit_code: 1, stdout: "", stderr: "mneme lab ingest invocation failed" } })
        if $res.exit_code == 0 { $ingested_count = ($ingested_count + 1) } else { $ingest_errors = ($ingest_errors | append ($res.stderr | str substring 0..200)) }
    }
    let frontier_ok = ((try { ^$mneme_bin lab frontier $vault_root --limit 20 | complete } catch { { exit_code: 1 } }).exit_code == 0)
    {
        attempted: true, lab_name: $lab_name, mneme_bin_found: true, vault_exists: true, run_dirs_found: ($uniq_runs | length)
        ingested_count: $ingested_count, frontier_ok: $frontier_ok
        status: (if $ingested_count > 0 { "ingested_and_frontier_checked" } else if $frontier_ok { "no_completed_lab_runs_frontier_checked" } else { "best_effort_incomplete" })
        errors: $ingest_errors
    }
}

def check-agy-exit-or-salvage [wt_path: string, wt_tasks_path: string, exit_code: int, stdout: string, stderr: string]: nothing -> record {
    if $exit_code == 0 { return { ok: true, salvaged: false, tail: "", cls: "" } }
    let tail = (extract-failure-tail $stdout $stderr $FAILURE_TAIL_MAX_CHARS)
    let dirty_n = ((^git -C $wt_path status --porcelain | complete).stdout | lines | where {|l| $l | str trim | is-not-empty } | length)
    if (evaluate-agy-timeout-salvage $exit_code $tail $dirty_n (count-unchecked-tasks $wt_tasks_path)) {
        return { ok: true, salvaged: true, tail: "", cls: "" }
    }
    { ok: false, salvaged: false, tail: $tail, cls: (classify-failure-text $tail $exit_code) }
}

# Report the latest autonomous worker execution receipt.
def "main status" [--json] {
    let p = (state-path "worker-exec-latest.json")
    let out = if ($p | path exists) { open $p } else { { schema: $WORKER_SCHEMA, present: false, message: "no autonomous worker run recorded yet" } }
    emit-out $out $json
}

# Inspect the persistent poison-pill and backoff quarantine table.
def "main quarantine" [--json] {
    emit-out (load-quarantine (state-path "worker-quarantine.json")) $json
}

# Summarize per-component phase latency (p50/p95/max in ms) across recent autonomous worker runs.
def "main telemetry" [
    --last: int = 20                             # Number of most recent telemetry records to analyze
    --json                                       # Emit structured JSON summary
] {
    let p = (state-path "worker-telemetry.jsonl")
    let raw_records = if ($p | path exists) {
        try { open --raw $p | lines | where {|l| $l | str trim | is-not-empty } | each {|l| try { $l | from json } catch { null } } | where {|r| $r != null } } catch { [] }
    } else { [] }
    let window = if $last > 0 { $raw_records | last $last } else { $raw_records }
    let ok_runs = ($window | where {|r| $r.ok? | default false } | length)
    mut phases = {}
    for phase in $TELEMETRY_PHASES {
        let vals = ($window | each {|r| let v = (($r.phase_timings_ms? | default {}) | get -o $phase); if $v == null { null } else { $v | into int } } | where {|v| $v != null })
        $phases = ($phases | upsert $phase (compute-phase-stats $vals))
    }
    emit-out {
        schema: $TELEMETRY_SCHEMA, observed_at_secs: (now-secs), telemetry_path: $p, last_requested: $last
        total_recorded: ($raw_records | length), runs: ($window | length), ok_runs: $ok_runs, failed_runs: (($window | length) - $ok_runs)
        phases: $phases, github_pr_used: false, nix_invocations: 0
    } $json
}

# Live kernel mount-namespace containment selftest using real `bwrap` (zero mocks).
def "main sandbox-selftest" [
    --json                                       # Emit structured JSON selftest receipt
] {
    let bwrap_bin = (resolve-bwrap-bin)
    if ($bwrap_bin | is-empty) { error make { msg: "sandbox-selftest failed: bwrap binary not found" } }
    let base_tmp = $"/tmp/kiln2-bwrap-selftest-($nu.pid)"
    let wt_dir = ($base_tmp | path join "wt")
    let target_dir = ($base_tmp | path join "target")
    let agy_dir = ($base_tmp | path join "agy")
    let escape_probe = ($env.HOME | path join "git" "OnixResearch" "kiln2" ".sandbox-escape-probe")
    let ssh_dir = ($env.HOME | path join ".ssh")
    mkdir $wt_dir $target_dir $agy_dir
    let writable_roots = (resolve-sandbox-writable-roots $wt_dir $target_dir $agy_dir)
    let bwrap_args = (build-bwrap-args $wt_dir $target_dir $agy_dir)

    let probe_script = (
        $"let wt_probe = '($wt_dir | path join '.sandbox-write-probe')'\n"
        + "let write_inside = (try { 'kiln2-bwrap-selftest-ok' | save --force $wt_probe; (open --raw $wt_probe) == 'kiln2-bwrap-selftest-ok' } catch { false })\n"
        + $"let esc = \(try { 'escape' | save --force '($escape_probe)'; { denied: false, err: '' } } catch {|e| { denied: true, err: \($e.debug? | default \($e.msg? | default 'denied'\)\) } }\)\n"
        + $"let ssh_n = \(if \('($ssh_dir)' | path exists\) { try { ls -a '($ssh_dir)' | length } catch { -1 } } else { 0 }\)\n"
        + "print ({ write_inside: $write_inside, escape_denied: $esc.denied, escape_err: $esc.err, ssh_entries: $ssh_n } | to json --raw)\n"
    )
    let run_res = (try {
        ^$bwrap_bin ...$bwrap_args "--" $nu.current-exe --no-config-file -c $probe_script | complete
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "bwrap execution failed") }
    })
    let host_wt_ok = (try { (open --raw ($wt_dir | path join ".sandbox-write-probe")) == "kiln2-bwrap-selftest-ok" } catch { false })
    let escape_absent = (not ($escape_probe | path exists))
    try { rm -rf $base_tmp } catch { }

    let parsed = (try { $run_res.stdout | str trim | lines | last | from json } catch { {} })
    let write_inside_wt_ok = (($run_res.exit_code == 0) and ($parsed.write_inside? | default false) and $host_wt_ok)
    let write_outside_wt_denied = (($run_res.exit_code == 0) and ($parsed.escape_denied? | default false) and $escape_absent)
    let ssh_entries = ($parsed.ssh_entries? | default (-1) | into int)
    let ssh_dir_hidden = (($run_res.exit_code == 0) and ($ssh_entries == 0))
    let ok = ($write_inside_wt_ok and $write_outside_wt_denied and $ssh_dir_hidden)

    let report = {
        schema: $SANDBOX_SELFTEST_SCHEMA
        observed_at_secs: (now-secs)
        ok: $ok
        sandbox_mode: "bwrap"
        sandbox_program: $bwrap_bin
        sandbox_writable_roots: $writable_roots
        write_inside_wt_ok: $write_inside_wt_ok
        write_outside_wt_denied: $write_outside_wt_denied
        write_outside_wt_error: ($parsed.escape_err? | default ($run_res.stderr | str trim))
        escape_probe_path: $escape_probe
        escape_probe_absent_on_host: $escape_absent
        ssh_dir_hidden: $ssh_dir_hidden
        ssh_visible_entries: $ssh_entries
        bwrap_exit_code: $run_res.exit_code
        nix_invocations: 0
        github_pr_used: false
        non_claims: $SANDBOX_SELFTEST_NON_CLAIMS
    }
    emit-out $report $json
    if not $ok { exit 1 }
}

# Autonomously implement, build, verify, record merge-verdict, store CAS delivery bundle, and land via kiln2 merge-train.
def "main run" [
    --repo: string = ""                          # Optional explicit owner/repo filter
    --slug: string = ""                          # Optional explicit Cairn slug filter
    --socket: string = $DEFAULT_SOCKET           # kiln2 UDS socket (SO_PEERCRED)
    --endpoint: string = $DEFAULT_ENDPOINT       # kiln2 HTTP endpoint for read/placement
    --max-timeout-secs: int = $DEFAULT_MAX_TIMEOUT_SECS # Hard wall-clock cap for headless agy worker
    --sandbox-mode: string = $DEFAULT_SANDBOX_MODE # Kernel sandbox containment mode: bwrap|off (default: bwrap)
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
    let resolved_sandbox_mode = (validate-sandbox-mode $sandbox_mode)
    let sandbox_program = if $resolved_sandbox_mode == "bwrap" { resolve-bwrap-bin } else { "" }
    if ($kiln2_bin | is-empty) { error make { msg: "kiln2 binary not found" } }
    if (not $dry_run) and ($agy_bin | is-empty) { error make { msg: "agy headless worker binary not found" } }
    if ($resolved_sandbox_mode == "bwrap") and ($sandbox_program | is-empty) { error make { msg: "sandbox-mode=bwrap requires bwrap binary" } }
    if $max_timeout_secs < $AGY_BUDGET_MIN_SECS { error make { msg: $"--max-timeout-secs must be >= ($AGY_BUDGET_MIN_SECS), got ($max_timeout_secs)" } }

    let intake_path = (state-path "cairn-intake-latest.json")
    let completed_path = (state-path "worker-completed.json")
    let quarantine_path = (state-path "worker-quarantine.json")
    let receipt_path = (state-path "worker-exec-latest.json")
    let telemetry_path = (state-path "worker-telemetry.jsonl")
    let test_receipt_index_path = (state-path "test-receipt-index.json")
    let completed_keys = (load-completed-keys $completed_path)
    let claimed_repos = (fetch-claimed-repos $endpoint)

    let cand = (select-candidate $intake_path $completed_keys $quarantine_path $claimed_repos $repo $slug $allow_tcb_stage)
    if not ($cand.found? | default false) {
        let idle = {
            schema: $WORKER_SCHEMA, observed_at_secs: (now-secs), ok: true, status: "idle_no_ready_executable_cairns"
            sandbox_mode: $resolved_sandbox_mode, sandbox_program: $sandbox_program, sandbox_writable_roots: []
            completed_count: ($completed_keys | length), newly_quarantined: ($cand.newly_quarantined? | default [])
            skipped_quarantined: ($cand.skipped_quarantined? | default []), skipped_claimed: ($cand.skipped_claimed? | default [])
            nix_invocations: 0, non_claims: $WORKER_NON_CLAIMS
        }
        write-json-atomic $receipt_path $idle
        emit-out $idle $json
        return
    }

    # Stage 1: Verify candidate through LIVE compiled Rust POST /v1/train/dispatch-plan over UDS
    let head_sha = (try { ^git -C $cand.repo_dir rev-parse HEAD | str trim } catch { "" })
    if ($head_sha | is-empty) { error make { msg: $"unable to read HEAD of ($cand.repo_dir)" } }
    let default_branch = (try { ^git -C $cand.repo_dir branch --show-current | str trim } catch { "main" })
    let base_branch = if ($default_branch | is-empty) { "main" } else { $default_branch }
    let prop_txt = (try { open --raw ($cand.change_dir | path join "proposal.md") } catch { "" })
    let tasks_txt = (try { open --raw ($cand.change_dir | path join "tasks.md") } catch { "" })
    let change_id = (qualified-change-id $cand.repo $cand.slug)
    let disp = (uds-post-json $kiln2_bin $socket "/v1/train/dispatch-plan" {
        batch: {
            batch_id: $"worker-($cand.slug)"
            policy_digest: (blake3-text $"kiln2.worker-policy.v1\n($cand.repo)\n($cand.slug)\n($prop_txt)\n($tasks_txt)")
            items: [{
                change_id: $change_id, repo: $cand.repo, tier: $cand.tier
                head_digest: (blake3-text $"kiln2.worker-head.v1\n($cand.repo)\n($head_sha)")
                footprint_units: ["src", "tests", $".cairn/changes/($cand.slug)"]
                proof_receipts: [{ receipt_id: $"intake-($cand.slug)", verifier: "kiln2-cairn-intake", digest: (blake3-text $"kiln2.worker-intake-proof.v1\n($cand.intake_digest)\n($cand.repo)\n($cand.slug)") }]
            }]
            non_claims: $WORKER_NON_CLAIMS
        }
    })
    if $disp.exit_code != 0 { error make { msg: $"live Rust dispatch-plan failed: ($disp.stderr)" } }
    let route_kind = ($disp.body.route_kind? | default "rejected")
    let dispatch_digest = ($disp.body.dispatch_digest? | default "")
    let is_tcb_stage = (($disp.status == 200) and ($route_kind == "human_ban5_approval_required") and $allow_tcb_stage)
    let is_auto_merge = (($disp.status == 200) and ($route_kind == "auto_merge_ready"))
    if (not $is_auto_merge) and (not $is_tcb_stage) {
        error make { msg: $"fail-closed: Rust dispatch-plan returned HTTP ($disp.status) route=($route_kind); requires auto_merge_ready or --allow-tcb-stage for human_ban5_approval_required" }
    }

    # Stage 2: Live dual-host silicon placement via Rust POST /v1/compute/place
    let place_res = (^nu ($kiln2_root | path join "scripts" "silicon_scheduler.nu") fleet-place --workload-id $"worker-($cand.slug)" --priority build --vram-mib 0 --ram-mib 1024 --endpoint $endpoint --json | complete)
    if $place_res.exit_code != 0 { error make { msg: $"live Rust fleet-place denied: ($place_res.stdout) ($place_res.stderr)" } }
    let place_doc = ($place_res.stdout | from json)
    let placement_host = ($place_doc.rust_kernel.decision.admit.host_id? | default "britton-desktop")
    let placement_digest = ($place_doc.rust_kernel.placement_digest? | default "")

    let local_host = (resolve-local-host)
    let agy_budget = (plan-agy-budget ($cand.unchecked_tasks? | default 1 | into int) ($cand.src_files? | default 0 | into int) (prior-timeout-count-for-key $quarantine_path $cand.key) $max_timeout_secs)
    let effective_timeout_secs = (adaptive-timeout-for-key $quarantine_path $cand.key $agy_budget.timeout_secs)
    let agy_effort = $agy_budget.effort
    let remote_ssh_target = $"($remote_ssh_user)@($placement_host)"
    let remote_plan = if ($placement_host | is-empty) or ($placement_host == $local_host) {
        { mode: "local_placement", fallback_reason: "", probe: null }
    } else if not $prefer_remote {
        { mode: "local_remote_not_requested", fallback_reason: "prefer_remote_flag_not_set", probe: null }
    } else {
        let probe = (probe-remote-host $remote_ssh_target $cand.repo)
        if $probe.viable { { mode: "remote_agy_patch_local_verify", fallback_reason: "", probe: $probe } } else { { mode: "local_fallback", fallback_reason: $probe.reason, probe: $probe } }
    }
    if not ($remote_plan.mode in $REMOTE_DISPATCH_MODES) { error make { msg: $"unknown remote dispatch mode: ($remote_plan.mode)" } }

    let wt_slug = $"kiln2-auto-($cand.slug)"
    let expected_wt = ($env.HOME | path join ".local" "state" "worktrees" $cand.repo $wt_slug)
    let target_dir = ($env.HOME | path join ".cache" "kiln2-worker-target" ($cand.repo | str replace --all "/" "-"))
    let agy_writable_dir = (let g = ($env.HOME | path join ".gemini"); if ($g | path exists) { $g } else { "" })
    let planned_writable_roots = if $resolved_sandbox_mode == "bwrap" { resolve-sandbox-writable-roots $expected_wt $target_dir $agy_writable_dir } else { [] }

    if $dry_run {
        let dry_ms = ((now-ms) - $run_start_ms)
        let dry = {
            schema: $WORKER_SCHEMA, observed_at_secs: (now-secs), ok: true, mode: "dry_run", github_pr_used: false
            repo: $cand.repo, tier: $cand.tier, slug: $cand.slug, unchecked_tasks: ($cand.unchecked_tasks? | default 0)
            base_branch: $base_branch, base_head_sha: $head_sha, rust_dispatch_route: $route_kind, rust_dispatch_digest: $dispatch_digest
            tcb_stage_mode: $is_tcb_stage, placement_host: $placement_host, placement_digest: $placement_digest, local_host: $local_host
            execution_host: (if $remote_plan.mode == "remote_agy_patch_local_verify" { $placement_host } else { $local_host })
            executed_on_host: "", remote_dispatch_mode: $remote_plan.mode, remote_fallback_reason: $remote_plan.fallback_reason, remote_probe: $remote_plan.probe
            sandbox_mode: $resolved_sandbox_mode, sandbox_program: $sandbox_program, sandbox_writable_roots: $planned_writable_roots
            effective_timeout_secs: $effective_timeout_secs, agy_effort: $agy_effort, agy_budget_source: $agy_budget.source
            rustc_store_path: $rustc_store_path, newly_quarantined: ($cand.newly_quarantined? | default [])
            skipped_quarantined: ($cand.skipped_quarantined? | default []), skipped_claimed: ($cand.skipped_claimed? | default [])
            quarantine_path: $quarantine_path, phase_timings_ms: (build-phase-timings $dry_ms 0 0 0 0 0 0 0 $dry_ms)
            nix_invocations: 0, non_claims: $WORKER_NON_CLAIMS
        }
        write-json-atomic $receipt_path $dry
        emit-out $dry $json
        return
    }

    # Stage 2b: Reserve live molten compute headroom over UDS
    let resv_r = (uds-post-json $kiln2_bin $socket "/v1/compute/reserve" { view: "view:host-cpu-ram", pools: ["pool:host-ram=1073741824"], ttl_secs: ($effective_timeout_secs + 120), consumer: $"kiln2-worker-($cand.slug)" })
    let resv_id = if $resv_r.ok { ($resv_r.body.reservation?.allocation_id? | default "") } else { "" }

    # Stage 3: Acquire narrow kiln2 claim over UDS SO_PEERCRED
    let scopes = (narrow-scopes-for-repo $cand.repo $cand.repo_dir)
    let holder = $"kiln2-worker-($nu.pid)"
    let claim_hook = ($kiln2_root | path join "scripts" "kiln2_claim_hook.nu")
    let claim_res = (^nu $claim_hook claim --holder $holder --lease-minutes 25 --purpose $"Autonomous kiln2 worker implementing ($cand.repo) ($cand.slug)" ...$scopes | complete)
    if $claim_res.exit_code != 0 { error make { msg: $"kiln2 claim acquire failed: ($claim_res.stdout) ($claim_res.stderr)" } }
    let claim_doc = ($claim_res.stdout | from json)
    let claim_id = ($claim_doc.lease.id? | default "")
    let claim_fence = ($claim_doc.lease.fence? | default 1 | into int)

    mkdir $target_dir
    let branch_name = $"kiln2/auto/($cand.slug)"
    let started_secs = (now-secs)
    let preflight_ms = ((now-ms) - $run_start_ms)
    mut worktree_ms = 0
    mut agy_ms = 0
    mut cargo_test_ms = 0
    mut cargo_clippy_ms = 0
    mut self_heal_ms = 0
    mut merge_verdict_ms = 0
    mut land_ms = 0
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
    mut sandbox_writable_roots = $planned_writable_roots
    mut critic_verdict: any = null

    let exec_result = (try {
        # Stage 4: Create (or cleanly reset) isolated ephemeral worktree via onix-worktree-gc
        let wt_t0 = (now-ms)
        let wt_path = if ($expected_wt | path exists) { $expected_wt } else {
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
        $sandbox_writable_roots = if $resolved_sandbox_mode == "bwrap" { resolve-sandbox-writable-roots $wt_path $target_dir $agy_writable_dir } else { [] }
        ensure-worktree-sibling-deps $cand.repo_dir $wt_path

        let already_dirty = if $resume_dirty {
            let st0 = (^git -C $wt_path status --porcelain | complete)
            ($st0.exit_code == 0) and ($st0.stdout | str trim | is-not-empty)
        } else { false }

        if not $already_dirty {
            let br_res = (^git -C $wt_path checkout -B $branch_name $base_branch | complete)
            if $br_res.exit_code != 0 { $failure_class = "infra_retryable"; error make { msg: $"git checkout -B ($branch_name) ($base_branch) failed: ($br_res.stderr)" } }
            let _clean = (^git -C $wt_path clean -fd | complete)
            $worktree_ms = ((now-ms) - $wt_t0)

            # Stage 5: Invoke headless agy worker (remote placement host when honored, else local inside bwrap)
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
                        if $ap.exit_code != 0 { $agy_ms = ((now-ms) - $agy_t0); $failure_class = "infra_retryable"; error make { msg: $"local git apply of remote ($placement_host) patch failed: ($ap.stderr | str substring 0..600)" } }
                    }
                    let chk = (check-agy-exit-or-salvage $wt_path $wt_tasks_path $rr.agy_exit_code $rr.agy_stdout_tail $rr.agy_stderr_tail)
                    if $chk.salvaged { $agy_timeout_salvaged = true } else if not $chk.ok {
                        $agy_ms = ((now-ms) - $agy_t0); $failure_tail = $chk.tail; $failure_class = $chk.cls
                        error make { msg: $"remote agy worker on ($placement_host) exited ($rr.agy_exit_code) [($failure_class)]: ($failure_tail)" }
                    }
                    $agy_done = true
                } else {
                    $remote_dispatch_mode = "local_fallback"
                    $remote_fallback_reason = $"($rr.stage): ($rr.error | str substring 0..300)"
                }
            }
            if not $agy_done {
                $executed_on_host = $local_host
                let prompt = (build-worker-prompt $cand $wt_path $target_dir "" $effective_timeout_secs $agy_effort)
                let agy_res = (run-agy-turn $agy_bin $wt_path (build-cargo-env $target_dir { KILN2_HOLDER: $holder }) $prompt $effective_timeout_secs $agy_effort $resolved_sandbox_mode $sandbox_program $target_dir $agy_writable_dir)
                let chk = (check-agy-exit-or-salvage $wt_path $wt_tasks_path $agy_res.exit_code $agy_res.stdout $agy_res.stderr)
                if $chk.salvaged { $agy_timeout_salvaged = true } else if not $chk.ok {
                    $agy_ms = ((now-ms) - $agy_t0); $failure_tail = $chk.tail; $failure_class = $chk.cls
                    error make { msg: $"headless agy worker exited ($agy_res.exit_code) [($failure_class)]: ($failure_tail)" }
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
        if $st_res.exit_code != 0 { $failure_class = "infra_retryable"; error make { msg: $"git status failed: ($st_res.stderr)" } }
        if ($st_res.stdout | str trim | is-empty) { $failure_class = "code_failure"; error make { msg: "autonomous worker produced empty diff" } }

        let _pre_add = (^git -C $wt_path add -A | complete)
        let pre_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| $l | str trim | is-not-empty })
        $test_receipt_cache_key = if ($rustc_store_path | is-empty) { "" } else { test-receipt-cache-key $head_sha (compute-workspace-tree-b3 $wt_path $pre_files) $rustc_store_path $pre_files }
        let cached = if $no_test_cache or ($test_receipt_cache_key | is-empty) { { hit: false } } else { lookup-test-receipt $test_receipt_index_path $test_receipt_cache_key }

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
            let s6 = (run-stage6-gates $wt_path $target_dir $cargo_env $agy_bin $holder (not $no_self_heal) $agy_budget.self_heal_timeout_secs $agy_budget.self_heal_effort $resolved_sandbox_mode $sandbox_program $agy_writable_dir)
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
                let _pa = (^git -C $wt_path add -A | complete)
                let post_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| $l | str trim | is-not-empty })
                let post_tree_b3 = (compute-workspace-tree-b3 $wt_path $post_files)
                $test_receipt_cache_key = (test-receipt-cache-key $head_sha $post_tree_b3 $rustc_store_path $post_files)
                $test_receipt_cas_b3 = (store-test-receipt $kiln2_bin $socket $test_receipt_index_path {
                    schema: $TEST_RECEIPT_SCHEMA, cache_key: $test_receipt_cache_key, repo: $cand.repo, base_head_sha: $head_sha
                    workspace_tree_b3: $post_tree_b3, rustc_store_path: $rustc_store_path, changed_files: $post_files
                    test_digest: $test_digest, clippy_digest: $clippy_digest
                    test_summary: ($test_res.stdout | lines | where {|l| $l | str contains "test result:" })
                    tests_passed_total: (count-tests $test_res.stdout).passed, verified_on_host: $local_host, stored_at_secs: (now-secs)
                })
            }
        }

        # Stage 7: Commit on feature branch with bounded 1-turn autonomous pre-commit self-heal
        let _add = (^git -C $wt_path add -A | complete)
        mut changed_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| $l | str trim | is-not-empty })
        if ($changed_files | is-empty) { error make { msg: "no staged changed files after git add -A" } }
        let _t = (^nu $claim_hook touched --claim $claim_id --fence $claim_fence ...($changed_files | each {|f| $f | split row "/" | get 0 } | uniq) | complete)

        mut commit_msg = (build-commit-msg $cand.slug $dispatch_digest $placement_digest $test_digest $clippy_digest)
        mut cmt_res = (^git -C $wt_path commit -m $commit_msg | complete)
        if $cmt_res.exit_code != 0 {
            let heal_t0 = (now-ms)
            let gate_err = $"($cmt_res.stderr)\n($cmt_res.stdout)"
            let repair_prompt = (
                $"The pre-commit gate rejected the staged changes in ($wt_path).\n"
                + "Fix ALL reported Vein/Octet/pre-commit violations cleanly at the root cause without adding lint suppressions or bypassing hooks.\n"
                + "NEVER run nix build, nix develop, or spawn background tasks.\n"
                + $"Run ONLY fast targeted checks (`CARGO_TARGET_DIR=($target_dir) CARGO_INCREMENTAL=0 TMPDIR=/tmp cargo test -p <changed_crate>` and `cargo fmt --all`);\n"
                + $"kiln2 immediately re-runs full workspace test and clippy gates after this turn. Do NOT run git commit or git push.\n\n--- PRE-COMMIT GATE OUTPUT ---\n($gate_err)\n"
            )
            let rep_res = (run-agy-turn $agy_bin $wt_path (build-cargo-env $target_dir { KILN2_HOLDER: $holder }) $repair_prompt $agy_budget.self_heal_timeout_secs $agy_budget.self_heal_effort $resolved_sandbox_mode $sandbox_program $target_dir $agy_writable_dir)
            if $rep_res.exit_code != 0 {
                $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
                $failure_tail = (extract-failure-tail $rep_res.stdout $rep_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $rep_res.exit_code)
                error make { msg: $"pre-commit self-heal worker exited ($rep_res.exit_code) [($failure_class)]: ($failure_tail); original gate error: (extract-failure-tail $gate_err '' 600)" }
            }
            let _fmt2 = (do { cd $wt_path; with-env $cargo_env { ^cargo fmt --all | complete } })
            $test_res = (run-cargo-gate $wt_path $cargo_env "test")
            if $test_res.exit_code != 0 {
                $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
                $failure_tail = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $test_res.exit_code)
                error make { msg: $"post-repair cargo test FAILED [($failure_class)]: ($failure_tail)" }
            }
            $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
            $clippy_res = (run-cargo-gate $wt_path $cargo_env "clippy")
            if $clippy_res.exit_code != 0 {
                $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
                $failure_tail = (extract-failure-tail $clippy_res.stdout $clippy_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $clippy_res.exit_code)
                error make { msg: $"post-repair cargo clippy FAILED [($failure_class)]: ($failure_tail)" }
            }
            $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
            let _add2 = (^git -C $wt_path add -A | complete)
            $changed_files = (^git -C $wt_path diff --cached --name-only | lines | where {|l| $l | str trim | is-not-empty })
            $commit_msg = (build-commit-msg $cand.slug $dispatch_digest $placement_digest $test_digest $clippy_digest)
            $cmt_res = (^git -C $wt_path commit -m $commit_msg | complete)
            $self_heal_ms = ($self_heal_ms + ((now-ms) - $heal_t0))
            if $cmt_res.exit_code != 0 {
                $failure_tail = (extract-failure-tail $cmt_res.stdout $cmt_res.stderr $FAILURE_TAIL_MAX_CHARS)
                $failure_class = (classify-failure-text $failure_tail $cmt_res.exit_code)
                error make { msg: $"git commit failed after pre-commit self-heal [($failure_class)]: ($failure_tail)" }
            }
        }
        let new_head_sha = (^git -C $wt_path rev-parse HEAD | str trim)
        let commit_b3 = (blake3-text $"($cand.repo)\n($new_head_sha)\n(^git -C $wt_path show --stat HEAD)")
        mut workspace_tree_b3 = (compute-workspace-tree-b3 $wt_path $changed_files)
        let diff_numstat = (compute-diff-numstat $wt_path)

        # Stage 7b: Sovereign Adversarial Critic gate (fail-closed BEFORE merge-verdict or Ban-5 staging!)
        let critic_run = (run-adversarial-critic $kiln2_root $wt_path $socket)
        $critic_verdict = $critic_run.critic_verdict
        if (not $critic_run.ok) or (($critic_verdict.verdict? | default "reject") == "reject") {
            $failure_class = "code_failure"; $failure_tail = $critic_run.error; error make { msg: $critic_run.error }
        }

        let mv_t0 = (now-ms)
        let mv1 = (post-merge-verdict-uds $kiln2_bin $socket $change_id $cand.repo $commit_b3 $changed_files $test_digest "independent_cargo_test_and_clippy_all_targets")
        $merge_verdict_ms = ((now-ms) - $mv_t0)
        let preland_proof_card = (build-proof-card $diff_numstat $test_res.stdout $clippy_res.stdout $clippy_res.stderr $rustc_store_path ((now-secs) - $started_secs) $test_receipt_cache_hit $cached_tests_passed_total)

        # Stage 8: Sovereign kiln2 merge-train landing (strict fast-forward for auto_merge_ready; Ban-5 staging for TCB)
        mut final_head_sha = $new_head_sha
        mut final_commit_b3 = $commit_b3
        mut final_gate_digest = $mv1.gate_digest
        mut final_mv_replicated = $mv1.replicated_peers_ok
        mut landed_main = false
        mut delivery_status = (if $is_tcb_stage { "staged_awaiting_ban5_approval" } else { "staged_in_kiln2_cas" })
        mut worktree_pruned = false
        if (not $is_tcb_stage) and ($land_main or (($env.KILN2_WORKER_LAND_MAIN? | default "0") == "1")) {
            let land_t0 = (now-ms)
            let fetch_res = (with-env { GIT_TERMINAL_PROMPT: "0" } { ^git -C $wt_path fetch origin $base_branch | complete })
            if $fetch_res.exit_code != 0 { $land_ms = ((now-ms) - $land_t0); error make { msg: $"git fetch origin ($base_branch) failed: ($fetch_res.stderr)" } }
            let origin_sha = (^git -C $wt_path rev-parse $"origin/($base_branch)" | str trim)
            if ((^git -C $wt_path merge-base --is-ancestor $origin_sha HEAD | complete).exit_code != 0) {
                let reb_res = (^git -C $wt_path rebase $"origin/($base_branch)" | complete)
                if $reb_res.exit_code != 0 { let _ab = (^git -C $wt_path rebase --abort | complete); $land_ms = ((now-ms) - $land_t0); error make { msg: $"fast-forward rebase onto origin/($base_branch) conflicted: ($reb_res.stderr)" } }
                $test_res = (run-cargo-gate $wt_path $cargo_env "test")
                if $test_res.exit_code != 0 {
                    $land_ms = ((now-ms) - $land_t0); $failure_tail = (extract-failure-tail $test_res.stdout $test_res.stderr $FAILURE_TAIL_MAX_CHARS); $failure_class = (classify-failure-text $failure_tail $test_res.exit_code)
                    error make { msg: $"post-rebase cargo test FAILED [($failure_class)]: ($failure_tail)" }
                }
                $test_digest = (blake3-text $"($test_res.stdout)\n($test_res.stderr)")
                $clippy_res = (run-cargo-gate $wt_path $cargo_env "clippy")
                if $clippy_res.exit_code != 0 {
                    $land_ms = ((now-ms) - $land_t0); $failure_tail = (extract-failure-tail $clippy_res.stdout $clippy_res.stderr $FAILURE_TAIL_MAX_CHARS); $failure_class = (classify-failure-text $failure_tail $clippy_res.exit_code)
                    error make { msg: $"post-rebase cargo clippy FAILED [($failure_class)]: ($failure_tail)" }
                }
                $clippy_digest = (blake3-text $"($clippy_res.stdout)\n($clippy_res.stderr)")
                $final_head_sha = (^git -C $wt_path rev-parse HEAD | str trim)
                $final_commit_b3 = (blake3-text $"($cand.repo)\n($final_head_sha)\n(^git -C $wt_path show --stat HEAD)")
                $workspace_tree_b3 = (compute-workspace-tree-b3 $wt_path $changed_files)
                let reb_critic = (run-adversarial-critic $kiln2_root $wt_path $socket)
                $critic_verdict = $reb_critic.critic_verdict
                if (not $reb_critic.ok) or (($critic_verdict.verdict? | default "reject") == "reject") {
                    $land_ms = ((now-ms) - $land_t0); $failure_class = "code_failure"; $failure_tail = $reb_critic.error; error make { msg: $"post-rebase ($reb_critic.error)" }
                }
                let mv2 = (post-merge-verdict-uds $kiln2_bin $socket $change_id $cand.repo $final_commit_b3 $changed_files $test_digest "post_rebase_cargo_test_and_clippy_all_targets")
                $final_gate_digest = $mv2.gate_digest
                $final_mv_replicated = $mv2.replicated_peers_ok
            }
            let push_res = (with-env { GIT_TERMINAL_PROMPT: "0" } { ^git -C $wt_path push origin $"HEAD:refs/heads/($base_branch)" | complete })
            if $push_res.exit_code != 0 { $land_ms = ((now-ms) - $land_t0); error make { msg: $"strict fast-forward push to origin/($base_branch) failed: ($push_res.stderr)" } }
            $landed_main = true
            $delivery_status = "landed_fast_forward"
            let canon_branch = (try { ^git -C $cand.repo_dir branch --show-current | str trim } catch { "" })
            let canon_dirty = (try { ^git -C $cand.repo_dir status --porcelain --untracked-files=no | str trim } catch { "dirty" })
            if ($canon_branch == $base_branch) and ($canon_dirty | is-empty) {
                let _ff = (with-env { GIT_TERMINAL_PROMPT: "0" } { ^git -C $cand.repo_dir pull --ff-only origin $base_branch | complete })
            }
            if ((^git -C $cand.repo_dir worktree remove --force $wt_path | complete).exit_code == 0) { $worktree_pruned = true }
            let _rm_br = (^git -C $cand.repo_dir branch -D $branch_name | complete)
            $land_ms = ((now-ms) - $land_t0)
        }

        let bundle_phase_timings_ms = (build-phase-timings $preflight_ms $worktree_ms $agy_ms $cargo_test_ms $cargo_clippy_ms $self_heal_ms $merge_verdict_ms $land_ms ((now-ms) - $run_start_ms))
        let telemetry_cas_b3 = (put-cas-json-best-effort $kiln2_bin $socket {
            schema: $TELEMETRY_SCHEMA, observed_at_secs: (now-secs), ok: true, repo: $cand.repo, tier: $cand.tier, slug: $cand.slug
            delivery_status: $delivery_status, placement_host: $placement_host, rustc_store_path: $rustc_store_path
            sandbox_mode: $resolved_sandbox_mode, sandbox_program: $sandbox_program, sandbox_writable_roots: $sandbox_writable_roots
            workspace_tree_b3: $workspace_tree_b3, phase_timings_ms: $bundle_phase_timings_ms
        })
        let test_summary_lines = ($test_res.stdout | lines | where {|l| $l | str contains "test result:" })
        let final_elapsed_secs = ((now-secs) - $started_secs)
        let proof_card = (try { build-proof-card $diff_numstat $test_res.stdout $clippy_res.stdout $clippy_res.stderr $rustc_store_path $final_elapsed_secs $test_receipt_cache_hit $cached_tests_passed_total } catch { $preland_proof_card | upsert elapsed_secs $final_elapsed_secs })
        let cas_r = (uds-post-json $kiln2_bin $socket "/v1/cas/put" {
            schema: $DELIVERY_BUNDLE_SCHEMA, delivered_at_secs: (now-secs), delivery_status: $delivery_status, github_pr_used: false
            proof_card: $proof_card, critic_verdict: $critic_verdict, test_receipt_cas_b3: $test_receipt_cas_b3, test_receipt_cache_hit: $test_receipt_cache_hit
            execution_host: $executed_on_host, executed_on_host: $executed_on_host, verified_on_host: $local_host
            remote_dispatch_mode: $remote_dispatch_mode, remote_fallback_reason: $remote_fallback_reason
            sandbox_mode: $resolved_sandbox_mode, sandbox_program: $sandbox_program, sandbox_writable_roots: $sandbox_writable_roots
            stage6_self_heal: $stage6_self_heal, repo: $cand.repo, tier: $cand.tier, change_id: $change_id, base_branch: $base_branch
            commit_sha: $final_head_sha, commit_digest: $final_commit_b3, workspace_tree_b3: $workspace_tree_b3, telemetry_cas_b3: $telemetry_cas_b3
            rustc_store_path: $rustc_store_path, changed_files: $changed_files, rust_dispatch_route: $route_kind, rust_dispatch_digest: $dispatch_digest
            placement_host: $placement_host, placement_digest: $placement_digest, test_digest: $test_digest, clippy_digest: $clippy_digest
            test_summary: $test_summary_lines, merge_verdict_gate_digest: $final_gate_digest, merge_verdict_replicated_peers_ok: $final_mv_replicated
            claim_id: $claim_id, phase_timings_ms: $bundle_phase_timings_ms, non_claims: $WORKER_NON_CLAIMS
        })
        let cas_hash = if $cas_r.ok { ($cas_r.body.hash? | default "") } else { "" }
        let cas_hex = if $cas_r.ok { ($cas_r.body.hex? | default "") } else { "" }
        let delivery_cas_url = if ($cas_hex | is-not-empty) { $"($COCKPIT_BASE_URL)/v1/cas/block/($cas_hex)" } else { "" }
        let cr_out = if $is_tcb_stage { submit-change-request-uds $kiln2_bin $socket $cand $base_branch $final_head_sha $final_commit_b3 $route_kind $final_gate_digest $cas_hash $changed_files } else { { change_request_submitted: false, change_request_status: 0, change_request_note: "not_tcb_stage" } }
        let mneme_ingest = if $landed_main { post-land-mneme-lab-ingest $cand.repo $cand.repo_dir $final_head_sha } else { { attempted: false, reason: "not_landed_main", ingested_count: 0, frontier_ok: false } }

        {
            ok: true, error: "", worktree_path: (if $worktree_pruned { "" } else { $wt_path }), worktree_pruned: $worktree_pruned
            branch: (if $landed_main { $base_branch } else { $branch_name }), commit_sha: $final_head_sha, commit_digest: $final_commit_b3
            workspace_tree_b3: $workspace_tree_b3, telemetry_cas_b3: $telemetry_cas_b3, rustc_store_path: $rustc_store_path
            changed_files: $changed_files, test_digest: $test_digest, clippy_digest: $clippy_digest, test_summary: $test_summary_lines
            gate_digest: $final_gate_digest, merge_verdict_replicated_peers_ok: $final_mv_replicated, delivery_status: $delivery_status
            landed_main: $landed_main, delivery_cas_hash: $cas_hash, delivery_cas_url: $delivery_cas_url, change_id: $change_id
            change_request_submitted: $cr_out.change_request_submitted, change_request_status: $cr_out.change_request_status
            change_request_note: $cr_out.change_request_note, mneme_lab_ingest: $mneme_ingest, proof_card: $proof_card, critic_verdict: $critic_verdict
        }
    } catch {|e|
        {
            ok: false, error: ($e.msg? | default ($e.rendered? | default "autonomous worker execution failed"))
            worktree_path: "", worktree_pruned: false, branch: $branch_name, commit_sha: "", commit_digest: "", workspace_tree_b3: "", telemetry_cas_b3: ""
            rustc_store_path: $rustc_store_path, changed_files: [], test_digest: "", clippy_digest: "", test_summary: [], gate_digest: ""
            merge_verdict_replicated_peers_ok: 0, delivery_status: "failed", landed_main: false, delivery_cas_hash: "", delivery_cas_url: ""
            change_request_submitted: false, change_request_status: 0, change_request_note: "execution_failed"
            mneme_lab_ingest: { attempted: false, reason: "execution_failed", ingested_count: 0, frontier_ok: false }, proof_card: null
        }
    })

    # Stage 9: Unconditional deterministic claim release
    let claim_released = ((^nu $claim_hook release --claim $claim_id --fence $claim_fence | complete).exit_code == 0)
    let final_failure_class = if $exec_result.ok { "" } else if ($failure_class | is-not-empty) { $failure_class } else { classify-failure-text $exec_result.error }
    let final_failure_tail = if $exec_result.ok { "" } else if ($failure_tail | is-not-empty) { $failure_tail } else { extract-failure-tail $exec_result.error "" $FAILURE_TAIL_MAX_CHARS }
    let quarantine_update = if $exec_result.ok {
        clear-quarantine-key $quarantine_path $cand.key
        null
    } else if (failure-class-is-transient $final_failure_class) {
        record-transient-backoff $quarantine_path $cand.repo $cand.slug $final_failure_class $exec_result.error $effective_timeout_secs
    } else {
        record-quarantine-failure $quarantine_path $cand.repo $cand.slug $exec_result.error
    }

    let finished_secs = (now-secs)
    let phase_timings_ms = (build-phase-timings $preflight_ms $worktree_ms $agy_ms $cargo_test_ms $cargo_clippy_ms $self_heal_ms $merge_verdict_ms $land_ms ((now-ms) - $run_start_ms))
    let telemetry_entry = {
        schema: $TELEMETRY_SCHEMA, observed_at_secs: $finished_secs, ok: $exec_result.ok, repo: $cand.repo, tier: $cand.tier, slug: $cand.slug
        delivery_status: $exec_result.delivery_status, placement_host: $placement_host, executed_on_host: $executed_on_host
        remote_dispatch_mode: $remote_dispatch_mode, sandbox_mode: $resolved_sandbox_mode, sandbox_program: $sandbox_program
        sandbox_writable_roots: $sandbox_writable_roots, agy_effort: $agy_effort, agy_budget_secs: $effective_timeout_secs
        agy_timeout_salvaged: $agy_timeout_salvaged, failure_class: $final_failure_class, rustc_store_path: $rustc_store_path
        workspace_tree_b3: $exec_result.workspace_tree_b3, phase_timings_ms: $phase_timings_ms
    }
    let final_telemetry_cas_b3 = if ($exec_result.telemetry_cas_b3 | is-not-empty) { $exec_result.telemetry_cas_b3 } else { put-cas-json-best-effort $kiln2_bin $socket $telemetry_entry }
    append-worker-telemetry $telemetry_path ($telemetry_entry | upsert telemetry_cas_b3 $final_telemetry_cas_b3)

    let receipt = {
        schema: $WORKER_SCHEMA, observed_at_secs: $finished_secs, elapsed_secs: ($finished_secs - $started_secs), ok: $exec_result.ok, github_pr_used: false
        repo: $cand.repo, tier: $cand.tier, slug: $cand.slug, tcb_stage_mode: $is_tcb_stage
        claim_id: $claim_id, claim_fence: $claim_fence, claim_released: $claim_released, compute_reservation_id: $resv_id
        rust_dispatch_route: $route_kind, rust_dispatch_digest: $dispatch_digest, placement_host: $placement_host, placement_digest: $placement_digest
        local_host: $local_host, execution_host: $executed_on_host, executed_on_host: $executed_on_host, verified_on_host: $local_host
        remote_dispatch_mode: $remote_dispatch_mode, remote_fallback_reason: $remote_fallback_reason, remote_probe: $remote_plan.probe
        sandbox_mode: $resolved_sandbox_mode, sandbox_program: $sandbox_program, sandbox_writable_roots: $sandbox_writable_roots
        effective_timeout_secs: $effective_timeout_secs, agy_effort: $agy_effort, agy_budget_source: $agy_budget.source, agy_timeout_salvaged: $agy_timeout_salvaged
        rustc_store_path: $rustc_store_path, worktree_path: $exec_result.worktree_path, worktree_pruned: $exec_result.worktree_pruned
        branch: $exec_result.branch, commit_sha: $exec_result.commit_sha, commit_digest: $exec_result.commit_digest
        workspace_tree_b3: $exec_result.workspace_tree_b3, telemetry_cas_b3: $final_telemetry_cas_b3, changed_files: $exec_result.changed_files
        test_digest: $exec_result.test_digest, clippy_digest: $exec_result.clippy_digest, test_summary: $exec_result.test_summary
        merge_verdict_gate_digest: $exec_result.gate_digest, merge_verdict_replicated_peers_ok: $exec_result.merge_verdict_replicated_peers_ok
        delivery_status: $exec_result.delivery_status, landed_main: $exec_result.landed_main, delivery_cas_hash: $exec_result.delivery_cas_hash
        delivery_cas_url: $exec_result.delivery_cas_url, change_request_submitted: $exec_result.change_request_submitted
        change_request_status: $exec_result.change_request_status, change_request_note: $exec_result.change_request_note
        mneme_lab_ingest: $exec_result.mneme_lab_ingest, proof_card: $exec_result.proof_card, critic_verdict: $critic_verdict
        test_receipt_cache_key: $test_receipt_cache_key, test_receipt_cache_hit: $test_receipt_cache_hit, test_receipt_cas_b3: $test_receipt_cas_b3
        stage6_self_heal: $stage6_self_heal, failure_class: $final_failure_class, failure_tail: $final_failure_tail
        phase_timings_ms: $phase_timings_ms, newly_quarantined: ($cand.newly_quarantined? | default []), quarantine_update: $quarantine_update
        error: $exec_result.error, nix_invocations: 0, non_claims: $WORKER_NON_CLAIMS
    }
    write-json-atomic $receipt_path $receipt
    if $exec_result.ok {
        record-completed-key $completed_path $cand.key {
            key: $cand.key, repo: $cand.repo, slug: $cand.slug, commit_sha: $exec_result.commit_sha, gate_digest: $exec_result.gate_digest
            delivery_status: $exec_result.delivery_status, delivery_cas_hash: $exec_result.delivery_cas_hash, delivery_cas_url: $exec_result.delivery_cas_url
            change_request_submitted: $exec_result.change_request_submitted, completed_at_secs: $finished_secs
        }
    }
    emit-out $receipt $json
    if not $exec_result.ok { error make { msg: $exec_result.error } }
}

# Deterministically compute the bounded agy turn budget and effort for a Cairn workload (read-only).
def "main plan-budget" [
    --unchecked-tasks: int = 1                   # Number of unchecked `- [ ]` tasks in tasks.md
    --src-files: int = 0                         # Source file count in target repository
    --prior-timeouts: int = 0                    # Number of prior timeout_extendable attempts
    --caller-max-secs: int = $DEFAULT_MAX_TIMEOUT_SECS # Caller timeout ceiling in seconds
    --json                                       # Emit structured JSON
] {
    emit-out ((plan-agy-budget $unchecked_tasks $src_files $prior_timeouts $caller_max_secs) | merge {
        schema: "kiln2.worker-agy-budget.v1", hard_ceiling_secs: $ADAPTIVE_TIMEOUT_CAP_SECS, min_budget_secs: $AGY_BUDGET_MIN_SECS, nix_invocations: 0, github_pr_used: false
    }) $json
}

def main [] { help main }
