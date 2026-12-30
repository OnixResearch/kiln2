#!/usr/bin/env nu
# Pure-Nushell zero-friction enforced agent claim hook for OnixResearch/kiln2.
#
# Supports Claude Code, Antigravity, OMP, and Codex lifecycle events:
#   PreToolUse  - Fail-closed-on-conflict check against live kiln2 active claims (exit 2 on overlap)
#   PostToolUse - Automatically records touched claim units via POST /v1/claims/touch
#   Stop        - Automatically releases active claims held by the terminating session on this host
#
# Usage:
#   nu scripts/kiln2_harness_hook.nu --agent <claude|antigravity|omp|codex> \
#      [--endpoint http://127.0.0.1:8096] [--session <id>] [--file <path>] [--fail-closed] \
#      <PreToolUse|PostToolUse|Stop>

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const VALID_AGENTS = ["claude", "antigravity", "omp", "codex"]
const VALID_EVENTS = ["PreToolUse", "PostToolUse", "Stop"]
const FILE_MUTATION_TOOLS = [
    "Write"
    "Edit"
    "MultiEdit"
    "NotebookEdit"
    "write_file"
    "edit_file"
    "replace_file_content"
    "multi_replace_file_content"
    "write"
    "edit"
    "apply_patch"
    "create_file"
    "update_file"
    "str_replace_editor"
]

def resolve-endpoint [override?: string]: nothing -> string {
    let raw = (
        $override
        | default ($env.KILN2_ENDPOINT? | default ($env.KILN2_URL? | default $DEFAULT_ENDPOINT))
        | str trim
    )
    if ($raw | is-empty) {
        $DEFAULT_ENDPOINT
    } else {
        $raw | str trim --right --char '/'
    }
}

def read-stdin-json [from_pipe: string]: nothing -> record {
    let raw = if ($from_pipe | is-not-empty) {
        $from_pipe
    } else if (is-terminal --stdin) {
        ""
    } else {
        try {
            let data = (open --raw /dev/stdin)
            if ($data | describe) == "binary" {
                $data | decode utf-8 | str trim
            } else {
                $data | into string | str trim
            }
        } catch {
            ""
        }
    }
    if ($raw | is-empty) {
        {}
    } else {
        try {
            let parsed = ($raw | from json)
            if ($parsed | describe | str starts-with "record") {
                $parsed
            } else {
                {}
            }
        } catch {
            {}
        }
    }
}

def normalize-session-id [raw: string]: nothing -> string {
    let trimmed = ($raw | str trim)
    if ($trimmed | is-empty) {
        ""
    } else if ($trimmed | str contains "@") {
        $trimmed | split row "@" --number 2 | get 0 | str trim
    } else {
        $trimmed
    }
}

def extract-session-id [override?: string, payload: record = {}]: nothing -> string {
    let from_cli = ($override | default "" | str trim)
    if ($from_cli | is-not-empty) {
        return (normalize-session-id $from_cli)
    }
    let from_json = (
        $payload.session_id?
        | default ($payload.sessionId? | default ($payload.conversation_id? | default ($payload.thread_id? | default "")))
        | into string
        | str trim
    )
    if ($from_json | is-not-empty) {
        return (normalize-session-id $from_json)
    }
    let from_env = (
        $env.KILN2_SESSION?
        | default ($env.KILN2_HOLDER? | default ($env.SWARM_SESSION? | default ""))
        | str trim
    )
    normalize-session-id $from_env
}

def extract-tool-name [payload: record]: nothing -> string {
    $payload.tool_name?
    | default ($payload.toolName? | default ($payload.tool? | default ""))
    | into string
    | str trim
}

def extract-file-path [override?: string, payload: record = {}]: nothing -> string {
    let from_cli = ($override | default "" | str trim)
    if ($from_cli | is-not-empty) {
        return $from_cli
    }
    let ti = ($payload.tool_input? | default ($payload.toolInput? | default ($payload.input? | default {})))
    let ti_rec = if ($ti | describe | str starts-with "record") { $ti } else { {} }
    let direct = (
        $ti_rec.file_path?
        | default ($ti_rec.path?
            | default ($ti_rec.Path?
                | default ($ti_rec.TargetFile?
                    | default ($ti_rec.target_file?
                        | default ($ti_rec.notebook_path?
                            | default ($payload.file_path? | default ($payload.path? | default "")))))))
        | into string
        | str trim
    )
    if ($direct | is-not-empty) {
        return $direct
    }
    let edits = ($ti_rec.edits? | default [])
    if ($edits | describe | str starts-with "list") or ($edits | describe | str starts-with "table") {
        if ($edits | is-not-empty) {
            let first = ($edits | get 0)
            if ($first | describe | str starts-with "record") {
                return (
                    $first.file_path?
                    | default ($first.path? | default "")
                    | into string
                    | str trim
                )
            }
        }
    }
    ""
}

def path-is-prefix [prefix: string, candidate: string]: nothing -> bool {
    if ($prefix | is-empty) or ($candidate | is-empty) {
        return false
    }
    if ($candidate | str starts-with $prefix) {
        let rest = ($candidate | str substring ($prefix | str length)..)
        $rest | str starts-with "/"
    } else {
        false
    }
}

def parse-scope-str [raw: string]: nothing -> record<target: string, unit: string> {
    let trimmed = ($raw | str trim)
    let parts = ($trimmed | split row -r '\s+' --number 2)
    if ($parts | length) == 2 {
        {
            target: ($parts | get 0 | str trim)
            unit: ($parts | get 1 | str trim | str trim --right --char '/')
        }
    } else {
        { target: "", unit: $trimmed }
    }
}

def scope-overlaps [a: record, b: record]: nothing -> bool {
    if ($a.target != $b.target) or ($a.target | is-empty) {
        return false
    }
    ($a.unit == ".") or ($b.unit == ".") or ($a.unit == $b.unit) or (path-is-prefix $a.unit $b.unit) or (path-is-prefix $b.unit $a.unit)
}

def projects-manifest-path []: nothing -> string {
    let from_self = try {
        let cur = ($env.CURRENT_FILE? | default "" | str trim)
        if ($cur | is-not-empty) {
            $cur | path dirname | path dirname | path join "deploy" "projects.ncl"
        } else {
            ""
        }
    } catch { "" }
    if ($from_self | is-not-empty) and ($from_self | path exists) {
        return $from_self
    }
    let from_home = ($env.HOME | path join "git" "OnixResearch" "kiln2" "deploy" "projects.ncl")
    if ($from_home | path exists) {
        return $from_home
    }
    ""
}

def projects-index-cache-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "projects-index.json"
}

def load-claim-units-from-cache [target: string]: nothing -> list<string> {
    let cache_path = (projects-index-cache-path)
    if not ($cache_path | path exists) {
        return []
    }
    try {
        let doc = (open $cache_path)
        let entry = ($doc.by_repo? | default {} | get -o $target)
        if $entry == null {
            []
        } else {
            $entry.claim_units? | default []
        }
    } catch {
        []
    }
}

def load-claim-units-for-repo [target: string]: nothing -> list<string> {
    let cached = (load-claim-units-from-cache $target)
    if ($cached | is-not-empty) {
        return $cached
    }
    let manifest = (projects-manifest-path)
    if ($manifest | is-empty) {
        return []
    }
    let lines = try { open --raw $manifest | lines } catch { [] }
    mut in_target = false
    mut in_units = false
    mut units: list<string> = []
    for line in $lines {
        let t = ($line | str trim)
        if ($t | str starts-with "repo = ") {
            let repo_val = (
                $t
                | str replace "repo = " ""
                | str trim --right --char ','
                | str trim --char '"'
            )
            $in_target = ($repo_val == $target)
            $in_units = false
        } else if $in_target and ($t | str starts-with "claim_units = [") {
            $in_units = true
        } else if $in_target and $in_units {
            if ($t | str starts-with "]") {
                return $units
            }
            let cleaned = ($t | str trim --right --char ',' | str trim --char '"')
            if ($cleaned | is-not-empty) and (not ($cleaned | str starts-with "#")) {
                $units = ($units | append $cleaned)
            }
        }
    }
    $units
}

def resolve-claim-unit [target: string, rel_path: string]: nothing -> string {
    let clean_rel = ($rel_path | str trim --char '/')
    if ($clean_rel | is-empty) {
        return "."
    }
    let claim_units = (load-claim-units-for-repo $target)
    mut best = ""
    for u in $claim_units {
        let cu = ($u | str trim --char '/')
        if ($cu == ".") {
            continue
        }
        if ($clean_rel == $cu) or (path-is-prefix $cu $clean_rel) {
            if ($cu | str length) > ($best | str length) {
                $best = $cu
            }
        }
    }
    if ($best | is-not-empty) {
        return $best
    }
    let segs = ($clean_rel | split row "/" | where {|s| $s | is-not-empty })
    if ($segs | is-empty) {
        "."
    } else {
        $segs | get 0
    }
}

def map-file-to-repo [raw_path: string]: nothing -> record {
    let trimmed = ($raw_path | str trim)
    if ($trimmed | is-empty) {
        return { matched: false, target: "", rel_path: "", unit: "" }
    }
    let abs_path = if ($trimmed | str starts-with "~") {
        $trimmed | path expand --no-symlink
    } else if ($trimmed | str starts-with "/") {
        $trimmed | path expand --no-symlink
    } else {
        $env.PWD | path join $trimmed | path expand --no-symlink
    }

    let git_root = ($env.HOME | path join "git" | path expand --no-symlink)
    if (path-is-prefix $git_root $abs_path) {
        let tail = ($abs_path | str substring (($git_root | str length) + 1)..)
        let segs = ($tail | split row "/" | where {|s| $s | is-not-empty })
        if ($segs | is-not-empty) {
            let first = ($segs | get 0)
            if $first == "onix-core" {
                let target = "OnixComputer/onix-core"
                let rel_path = if ($segs | length) > 1 {
                    $segs | skip 1 | str join "/"
                } else {
                    "."
                }
                let unit = (resolve-claim-unit $target $rel_path)
                return { matched: true, target: $target, rel_path: $rel_path, unit: $unit }
            }
            if $first == "kiln-fleet-sandbox" {
                let target = "brittonr/kiln-fleet-sandbox"
                let rel_path = if ($segs | length) > 1 {
                    $segs | skip 1 | str join "/"
                } else {
                    "."
                }
                let unit = (resolve-claim-unit $target $rel_path)
                return { matched: true, target: $target, rel_path: $rel_path, unit: $unit }
            }
            if ($segs | length) >= 2 {
                let org = $first
                let repo = ($segs | get 1)
                let target = $"($org)/($repo)"
                let rel_path = if ($segs | length) > 2 {
                    $segs | skip 2 | str join "/"
                } else {
                    "."
                }
                let unit = (resolve-claim-unit $target $rel_path)
                return { matched: true, target: $target, rel_path: $rel_path, unit: $unit }
            }
        }
    }

    let wt_root = ($env.HOME | path join ".local" "state" "worktrees" | path expand --no-symlink)
    if (path-is-prefix $wt_root $abs_path) {
        let tail = ($abs_path | str substring (($wt_root | str length) + 1)..)
        let segs = ($tail | split row "/" | where {|s| $s | is-not-empty })
        if ($segs | length) >= 3 {
            let org = ($segs | get 0)
            let repo = ($segs | get 1)
            let target = if ($repo == "onix-core") and (($org | str lowercase) in ["onixcomputer", "onixresearch"]) {
                "OnixComputer/onix-core"
            } else {
                $"($org)/($repo)"
            }
            let rel_path = if ($segs | length) > 3 {
                $segs | skip 3 | str join "/"
            } else {
                "."
            }
            let unit = (resolve-claim-unit $target $rel_path)
            return { matched: true, target: $target, rel_path: $rel_path, unit: $unit }
        }
    }

    { matched: false, target: "", rel_path: "", unit: "" }
}

def kiln2-get-safe [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 1sec --redirect-mode error $url)
        if $resp.status >= 200 and $resp.status < 300 {
            { ok: true, status: $resp.status, body: $resp.body, error: "" }
        } else {
            { ok: false, status: $resp.status, body: $resp.body, error: $"http status ($resp.status)" }
        }
    } catch {|err|
        { ok: false, status: 0, body: null, error: ($err.msg? | default "endpoint unreachable") }
    }
}

def kiln2-post-safe [url: string, payload: record]: nothing -> record {
    try {
        let resp = (
            http post --full --allow-errors --max-time 1sec --redirect-mode error
                --content-type application/json
                $url
                ($payload | to json --raw)
        )
        if $resp.status >= 200 and $resp.status < 300 {
            { ok: true, status: $resp.status, body: $resp.body, error: "" }
        } else {
            { ok: false, status: $resp.status, body: $resp.body, error: $"http status ($resp.status)" }
        }
    } catch {|err|
        { ok: false, status: 0, body: null, error: ($err.msg? | default "endpoint unreachable") }
    }
}

def handle-pre-tool-use [
    agent: string
    endpoint: string
    session_id: string
    mapped: record
    fail_closed: bool
] {
    let res = (kiln2-get-safe $"($endpoint)/v1/claims")
    if not $res.ok {
        let warn = {
            schema: "kiln2.harness-warning.v1"
            hook: "kiln2_harness_hook"
            event: "PreToolUse"
            agent: $agent
            status: "kiln2_unreachable"
            endpoint: $endpoint
            error: $res.error
            fail_closed: $fail_closed
        }
        print -e ($warn | to json --raw)
        if $fail_closed {
            exit 2
        }
        exit 0
    }

    let claims = ($res.body.claims? | default [])
    let want = { target: $mapped.target, unit: $mapped.rel_path }
    mut conflicts: list<record> = []

    for c in $claims {
        let c_sess = (normalize-session-id ($c.session_id? | default ""))
        if ($session_id | is-not-empty) and ($c_sess == $session_id) {
            continue
        }
        let raw_scopes = ($c.scopes? | default [])
        mut overlapping: list<string> = []
        for s in $raw_scopes {
            let parsed = (parse-scope-str ($s | into string))
            if (scope-overlaps $parsed $want) {
                $overlapping = ($overlapping | append ($s | into string))
            }
        }
        if ($overlapping | is-not-empty) {
            $conflicts = ($conflicts | append {
                claim_id: ($c.claim_id? | default "")
                session_id: $c_sess
                host: ($c.host? | default "")
                scopes: $raw_scopes
                overlapping_scopes: $overlapping
                expires_at_ms: ($c.expires_at_ms? | default 0)
                purpose: ($c.purpose? | default "")
            })
        }
    }

    if ($conflicts | is-not-empty) {
        let first = ($conflicts | get 0)
        let notice = {
            schema: "kiln2.harness-conflict.v1"
            hook: "kiln2_harness_hook"
            event: "PreToolUse"
            agent: $agent
            blocked: true
            target: $mapped.target
            unit: $mapped.unit
            file_rel_path: $mapped.rel_path
            session_id: $session_id
            claim_id: $first.claim_id
            foreign_session_id: $first.session_id
            host: $first.host
            scopes: $first.scopes
            overlapping_scopes: $first.overlapping_scopes
            expires_at_ms: $first.expires_at_ms
            conflicts: $conflicts
            remediation: $"Blocked by foreign claim ($first.claim_id) held by ($first.session_id)@($first.host). Inspect claims with `nu scripts/kiln2_claim_hook.nu status --url ($endpoint)` or coordinate before editing ($mapped.target) ($mapped.unit)."
        }
        print -e ($notice | to json)
        exit 2
    }

    exit 0
}

def handle-post-tool-use [
    endpoint: string
    session_id: string
    mapped: record
] {
    if ($session_id | is-empty) {
        exit 0
    }
    let res = (kiln2-get-safe $"($endpoint)/v1/claims")
    if not $res.ok {
        exit 0
    }
    let claims = ($res.body.claims? | default [])
    for c in $claims {
        let c_sess = (normalize-session-id ($c.session_id? | default ""))
        if $c_sess != $session_id {
            continue
        }
        let raw_scopes = ($c.scopes? | default [])
        let matches_target = (
            $raw_scopes
            | any {|s| (parse-scope-str ($s | into string)).target == $mapped.target }
        )
        if $matches_target {
            let cid = ($c.claim_id? | default "")
            let fence = ($c.fence? | default null)
            if ($cid | is-not-empty) {
                mut body = {
                    claim_id: $cid
                    paths: [$mapped.unit]
                    target: $mapped.target
                }
                if ($fence != null) {
                    $body = ($body | insert fence $fence)
                }
                let _touch = (kiln2-post-safe $"($endpoint)/v1/claims/touch" $body)
            }
        }
    }
    exit 0
}

def handle-stop [
    endpoint: string
    session_id: string
] {
    if ($session_id | is-empty) {
        exit 0
    }
    let local_host = (sys host | get hostname? | default "local")
    let res = (kiln2-get-safe $"($endpoint)/v1/claims")
    if not $res.ok {
        exit 0
    }
    let claims = ($res.body.claims? | default [])
    for c in $claims {
        let c_sess = (normalize-session-id ($c.session_id? | default ""))
        let c_host = ($c.host? | default "" | str trim)
        let is_local_host = (
            ($c_host == $local_host)
            or ($c_host == "local")
            or ($c_host == "localhost")
            or ($c_host | is-empty)
        )
        if ($c_sess == $session_id) and $is_local_host {
            let cid = ($c.claim_id? | default "")
            let fence = ($c.fence? | default null)
            if ($cid | is-not-empty) and ($fence != null) {
                let _rel = (kiln2-post-safe $"($endpoint)/v1/claims/release" {
                    claim_id: $cid
                    fence: $fence
                })
            }
        }
    }
    exit 0
}

# Zero-friction enforced agent claim harness hook for kiln2 (PreToolUse, PostToolUse, Stop).
def main [
    event: string                       # Lifecycle event: PreToolUse | PostToolUse | Stop
    --agent: string = "claude"          # Agent harness: claude | antigravity | omp | codex
    --endpoint: string                  # kiln2 HTTP endpoint (default http://127.0.0.1:8096)
    --session: string                   # Override session_id (otherwise read from stdin JSON/env)
    --file: string                      # Override target file path (otherwise read from stdin JSON)
    --fail-closed                       # Exit 2 on PreToolUse if kiln2 endpoint is unreachable
] {
    let from_pipe = ($in | default "" | into string | str trim)
    if ($agent not-in $VALID_AGENTS) {
        print -e $"invalid --agent '($agent)': expected one of ($VALID_AGENTS | str join ', ')"
        exit 1
    }
    if ($event not-in $VALID_EVENTS) {
        print -e $"invalid event '($event)': expected one of ($VALID_EVENTS | str join ', ')"
        exit 1
    }

    let base = (resolve-endpoint $endpoint)
    let need_stdin = (
        (($file | default "" | str trim) | is-empty)
        or (($session | default "" | str trim) | is-empty)
    )
    let payload = if $need_stdin { read-stdin-json $from_pipe } else { {} }
    let session_id = (extract-session-id $session $payload)

    if $event == "Stop" {
        handle-stop $base $session_id
        return
    }

    let cli_file = ($file | default "" | str trim)
    if ($cli_file | is-empty) {
        let tool_name = (extract-tool-name $payload)
        if ($tool_name | is-not-empty) and ($tool_name not-in $FILE_MUTATION_TOOLS) {
            exit 0
        }
    }

    let file_path = (extract-file-path $file $payload)
    if ($file_path | is-empty) {
        exit 0
    }

    let mapped = (map-file-to-repo $file_path)
    if not $mapped.matched {
        exit 0
    }

    if $event == "PreToolUse" {
        handle-pre-tool-use $agent $base $session_id $mapped $fail_closed
    } else if $event == "PostToolUse" {
        handle-post-tool-use $base $session_id $mapped
    }
}
