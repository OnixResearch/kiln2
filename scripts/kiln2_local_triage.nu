#!/usr/bin/env nu
# Local LLM Triage & Dual-Host VRAM Telemetry Probe (`kiln2_local_triage.nu`).
#
# Wave 41 Pillar #6:
#   - `probe --json`: probes live local desktop OpenAI-compatible inference endpoint
#     (`http://127.0.0.1:18081/v1/models`), read-only SSH probes `aspen3` inference ports
#     (`8080`, `18080`) without logging secrets, and collects live dual-host VRAM telemetry
#     from `silicon_scheduler.nu fleet-offers --json`.
#   - `summarize --repo <R> --slug <S> --json`: produces a crisp 3-bullet Cairn execution
#     brief / Change Request summary via live local OpenAI-compatible inference (`max_tokens: 256`,
#     15s timeout) with deterministic offline fallback when unavailable.

const PROBE_SCHEMA = "kiln2.local-triage-probe.v1"
const SUMMARY_SCHEMA = "kiln2.local-triage-summary.v1"
const DEFAULT_DESKTOP_URL = "http://127.0.0.1:18081"
const DEFAULT_ASPEN3_SSH = "brittonr@aspen3"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const PREFERRED_MODELS = [
    "opencode-go/qwen3.8-flash"
    "opencode-go/kimi-k3.2-flash"
    "opencode-go/mimo-v2.6-flash"
    "opencode-go/minimax-m3.1-flash"
]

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

def pick-preferred-model [model_ids: list<string>]: nothing -> string {
    for pref in $PREFERRED_MODELS {
        if ($pref in $model_ids) {
            return $pref
        }
    }
    let opencode_models = ($model_ids | where {|m| $m | str starts-with "opencode-go/" })
    if ($opencode_models | is-not-empty) {
        return ($opencode_models | first)
    }
    if ($model_ids | is-not-empty) {
        return ($model_ids | first)
    }
    ""
}

def probe-desktop-llm [base_url: string]: nothing -> record {
    let url = (($base_url | str trim --right --char '/') + "/v1/models")
    let t0 = (date now)
    let resp = (try {
        http get --full --allow-errors --max-time 4sec $url
    } catch {
        { status: 0, body: {} }
    })
    let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
    if $resp.status == 200 {
        let data = ($resp.body.data? | default [])
        let ids = ($data | each {|m| ($m.id? | default "") } | where {|id| $id | is-not-empty })
        let rec_model = (pick-preferred-model $ids)
        {
            endpoint: $url
            reachable: true
            http_status: 200
            latency_ms: $elapsed_ms
            model_count: ($ids | length)
            recommended_model: $rec_model
            sample_models: ($ids | first 8)
            status: "ready"
        }
    } else {
        {
            endpoint: $url
            reachable: false
            http_status: ($resp.status? | default 0 | into int)
            latency_ms: $elapsed_ms
            model_count: 0
            recommended_model: ""
            sample_models: []
            status: (if ($resp.status? | default 0) == 0 { "unreachable" } else { "http_error" })
        }
    }
}

def probe-aspen3-port [ssh_target: string, port: int]: nothing -> record {
    let t0 = (date now)
    let remote_url = ("http://127.0.0.1:" + ($port | into string) + "/v1/models")
    let cmd = ("curl -sS --max-time 3 -w '\n%{http_code}' " + $remote_url)
    let res = (try {
        ^ssh -o ConnectTimeout=4 -o BatchMode=yes $ssh_target $cmd | complete
    } catch {
        { exit_code: 255, stdout: "", stderr: "ssh_failed" }
    })
    let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
    if $res.exit_code != 0 {
        return {
            host: "aspen3"
            port: $port
            endpoint: $remote_url
            reachable: false
            http_status: 0
            latency_ms: $elapsed_ms
            model_count: 0
            status: "unreachable"
        }
    }
    let out_lines = ($res.stdout | lines)
    let code_str = (if ($out_lines | is-not-empty) { ($out_lines | last | str trim) } else { "0" })
    let http_status = (try { $code_str | into int } catch { 0 })
    let body_text = (if ($out_lines | length) > 1 { ($out_lines | drop 1 | str join "\n") } else { "" })
    let body_lower = ($body_text | str lowercase)
    if $http_status == 200 {
        let parsed = (try { $body_text | from json } catch { {} })
        let data = ($parsed.data? | default [])
        let ids = ($data | each {|m| ($m.id? | default "") } | where {|id| $id | is-not-empty })
        {
            host: "aspen3"
            port: $port
            endpoint: $remote_url
            reachable: true
            http_status: 200
            latency_ms: $elapsed_ms
            model_count: ($ids | length)
            sample_models: ($ids | first 6)
            status: "ready"
        }
    } else if ($http_status == 401) or ($http_status == 403) or ($body_lower | str contains "api key") or ($body_lower | str contains "authentication") {
        {
            host: "aspen3"
            port: $port
            endpoint: $remote_url
            reachable: true
            http_status: $http_status
            latency_ms: $elapsed_ms
            model_count: 0
            status: "auth_required"
        }
    } else if ($http_status == 404) or ($body_lower | str contains "not active") {
        {
            host: "aspen3"
            port: $port
            endpoint: $remote_url
            reachable: true
            http_status: $http_status
            latency_ms: $elapsed_ms
            model_count: 0
            status: "not_active"
        }
    } else {
        {
            host: "aspen3"
            port: $port
            endpoint: $remote_url
            reachable: false
            http_status: $http_status
            latency_ms: $elapsed_ms
            model_count: 0
            status: "unavailable"
        }
    }
}

def probe-vram-telemetry [endpoint: string]: nothing -> record {
    let kiln2_root = ($env.HOME | path join "git" "OnixResearch" "kiln2")
    let sched_script = ($kiln2_root | path join "scripts" "silicon_scheduler.nu")
    let res = (try {
        ^nu $sched_script fleet-offers --endpoint $endpoint --json | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "silicon_scheduler_failed" }
    })
    if $res.exit_code != 0 {
        return {
            ok: false
            error: ($res.stderr | str substring 0..240)
            vram_total_mib: 0
            vram_free_mib: 0
            vram_usable_after_headroom_mib: 0
            vram_total_gib: 0.0
            vram_free_gib: 0.0
            hosts: []
        }
    }
    let doc = (try { $res.stdout | from json } catch { {} })
    let totals = ($doc.fleet_totals? | default {})
    let vram_total_mib = ($totals.vram_total_mib? | default 0 | into int)
    let vram_free_mib = ($totals.vram_free_mib? | default 0 | into int)
    let vram_usable_mib = ($totals.vram_usable_after_headroom_mib? | default 0 | into int)
    let hosts_summary = (
        $doc.hosts?
        | default []
        | each {|h|
            let hv_tot = ($h.vram_total_mib? | default 0 | into int)
            let hv_free = ($h.vram_free_mib? | default 0 | into int)
            {
                host_id: ($h.host_id? | default "unknown")
                reachable: ($h.reachable? | default false)
                vram_total_mib: $hv_tot
                vram_free_mib: $hv_free
                vram_free_gib: (($hv_free / 1024.0) | math round --precision 2)
                ram_free_mib: ($h.ram_free_mib? | default 0 | into int)
                accelerator_slots_free: ($h.accelerator_slots_free? | default 0 | into int)
            }
        }
    )
    {
        ok: true
        schema: ($doc.schema? | default "")
        fleet_offers_digest: ($doc.fleet_offers_digest? | default "")
        host_count: ($doc.host_count? | default 0 | into int)
        all_reachable: ($doc.all_reachable? | default false)
        vram_total_mib: $vram_total_mib
        vram_free_mib: $vram_free_mib
        vram_usable_after_headroom_mib: $vram_usable_mib
        vram_total_gib: (($vram_total_mib / 1024.0) | math round --precision 2)
        vram_free_gib: (($vram_free_mib / 1024.0) | math round --precision 2)
        vram_usable_gib: (($vram_usable_mib / 1024.0) | math round --precision 2)
        ram_free_mib: ($totals.ram_free_mib? | default 0 | into int)
        hosts: $hosts_summary
    }
}

def deterministic-offline-bullets [
    repo: string
    slug: string
    prop_txt: string
    unchecked_tasks: list<string>
]: nothing -> list<string> {
    let title_line = (
        $prop_txt
        | lines
        | each {|l| $l | str trim }
        | where {|l| ($l | is-not-empty) and (not ($l | str starts-with "## ")) }
        | first
        | default $"Cairn ($slug)"
        | str replace -r '^#+\s*' ''
        | str trim
        | str substring 0..140
    )
    let first_task = (
        if ($unchecked_tasks | is-not-empty) {
            ($unchecked_tasks | first | str replace -r '^- \[ \]\s*(\[[^\]]+\]\s*)?' '' | str trim | str substring 0..140)
        } else {
            "No unchecked tasks remaining"
        }
    )
    let task_count = ($unchecked_tasks | length)
    [
        ("- Objective: " + $repo + " / " + $slug + " -- " + $title_line)
        ("- Deliverables: " + ($task_count | into string) + " unchecked task(s), starting with: " + $first_task)
        ("- Verification gate: isolated worktree foreground cargo test + cargo clippy --all-targets -- -D warnings + kiln2 merge-verdict & CAS bundle (zero Nix, zero GitHub PR)")
    ]
}

# Probe local desktop LLM, aspen3 inference ports, and live dual-host VRAM telemetry.
def "main probe" [
    --desktop-url: string = $DEFAULT_DESKTOP_URL
    --aspen3-host: string = $DEFAULT_ASPEN3_SSH
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    let t_wall0 = (date now)
    let tasks = [
        { key: "desktop" }
        { key: "aspen3_8080" }
        { key: "aspen3_18080" }
        { key: "aspen3_18081" }
        { key: "vram" }
    ]
    let results = ($tasks | par-each {|t|
        let t0 = (date now)
        let val = match $t.key {
            "desktop" => (probe-desktop-llm $desktop_url)
            "aspen3_8080" => (probe-aspen3-port $aspen3_host 8080)
            "aspen3_18080" => (probe-aspen3-port $aspen3_host 18080)
            "aspen3_18081" => (probe-aspen3-port $aspen3_host 18081)
            "vram" => (probe-vram-telemetry $endpoint)
            _ => ({})
        }
        let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
        { key: $t.key, elapsed_ms: $elapsed_ms, value: $val }
    })
    let probe_wall_ms = (((date now) - $t_wall0) / 1ms | math round | into int)
    let by_key = ($results | reduce --fold {} {|row, acc| $acc | upsert $row.key $row })
    let desktop = $by_key.desktop.value
    let aspen_8080 = $by_key.aspen3_8080.value
    let aspen_18080 = $by_key.aspen3_18080.value
    let aspen_18081 = $by_key.aspen3_18081.value
    let vram = $by_key.vram.value
    let both_hosts_green = ($desktop.reachable and $aspen_18081.reachable)
    let out = {
        schema: $PROBE_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $both_hosts_green
        both_hosts_green: $both_hosts_green
        ready_for_triage: $both_hosts_green
        recommended_model: $desktop.recommended_model
        component_timings_ms: {
            probe_wall_ms: $probe_wall_ms
            desktop_ms: $by_key.desktop.elapsed_ms
            aspen3_8080_ms: $by_key.aspen3_8080.elapsed_ms
            aspen3_18080_ms: $by_key.aspen3_18080.elapsed_ms
            aspen3_18081_ms: $by_key.aspen3_18081.elapsed_ms
            vram_ms: $by_key.vram.elapsed_ms
        }
        desktop_llm: $desktop
        aspen3_llm: {
            port_8080: $aspen_8080
            port_18080: $aspen_18080
            port_18081: $aspen_18081
        }
        vram_telemetry: $vram
        nix_invocations: 0
    }
    if $json { print ($out | to json --indent 2) } else { print $out }
}

# Generate a crisp 3-bullet Cairn execution brief / Change Request summary via local LLM with offline fallback.
def "main summarize" [
    --repo: string
    --slug: string
    --desktop-url: string = $DEFAULT_DESKTOP_URL
    --model: string = ""
    --timeout-secs: int = 15
    --json
] {
    let repo_dir = (resolve-repo-dir $repo)
    if ($repo_dir | is-empty) {
        error make { msg: $"repository checkout not found for ($repo)" }
    }
    let change_dir = ($repo_dir | path join ".cairn" "changes" $slug)
    let prop_path = ($change_dir | path join "proposal.md")
    let tasks_path = ($change_dir | path join "tasks.md")
    if (not ($prop_path | path exists)) and (not ($tasks_path | path exists)) {
        error make { msg: $"cairn proposal/tasks not found under ($change_dir)" }
    }
    let prop_txt = (try { open --raw $prop_path | str substring 0..2400 } catch { "" })
    let tasks_txt = (try { open --raw $tasks_path | str substring 0..2400 } catch { "" })
    let unchecked_tasks = (
        $tasks_txt
        | lines
        | where {|l| ($l | str trim | str starts-with "- [ ]") }
    )
    let fallback_bullets = (deterministic-offline-bullets $repo $slug $prop_txt $unchecked_tasks)

    let probe = (probe-desktop-llm $desktop_url)
    let chosen_model = if ($model | is-not-empty) { $model } else { $probe.recommended_model }

    mut source = "deterministic_offline_fallback"
    mut model_used = ""
    mut latency_ms = 0
    mut bullets = $fallback_bullets
    mut fallback_reason = ""

    if $probe.reachable and ($chosen_model | is-not-empty) {
        let chat_url = (($desktop_url | str trim --right --char '/') + "/v1/chat/completions")
        let user_prompt = (
            "Produce EXACTLY 3 concise markdown bullets (each starting with `- `) summarizing this Cairn for an autonomous worker execution brief and sovereign Change Request:\n"
            + "Bullet 1: Objective and scope.\n"
            + "Bullet 2: Unchecked deliverables and target source files.\n"
            + "Bullet 3: Verification gate and key risk/invariant.\n"
            + "No preamble, no code fences.\n\n"
            + "Repo: " + $repo + "\n"
            + "Cairn: " + $slug + "\n\n"
            + "Proposal:\n" + $prop_txt + "\n\n"
            + "Tasks:\n" + $tasks_txt
        )
        let req_body = {
            model: $chosen_model
            max_tokens: 256
            temperature: 0.2
            messages: [
                { role: "system", content: "You write terse, accurate 3-bullet engineering triage briefs." }
                { role: "user", content: $user_prompt }
            ]
        }
        let t0 = (date now)
        let max_dur = ($timeout_secs | into duration --unit sec)
        let resp = (try {
            http post --full --allow-errors --max-time $max_dur --content-type "application/json" $chat_url $req_body
        } catch {
            { status: 0, body: {} }
        })
        $latency_ms = (((date now) - $t0) / 1ms | math round | into int)
        if $resp.status == 200 {
            let content = ($resp.body.choices?.0?.message?.content? | default "" | str trim)
            if ($content | is-not-empty) {
                let parsed_bullets = (
                    $content
                    | lines
                    | each {|l| $l | str trim }
                    | where {|l| ($l | is-not-empty) }
                    | first 3
                    | each {|l| if ($l | str starts-with "- ") { $l } else { "- " + ($l | str replace -r '^[\*\d\.\)]\s*' '') } }
                )
                if ($parsed_bullets | length) > 0 {
                    $source = "local_llm"
                    $model_used = $chosen_model
                    $bullets = $parsed_bullets
                } else {
                    $fallback_reason = "empty_parsed_bullets"
                }
            } else {
                $fallback_reason = "empty_llm_content"
            }
        } else {
            $fallback_reason = ("llm_http_" + ($resp.status? | default 0 | into string))
        }
    } else {
        $fallback_reason = (if not $probe.reachable { "desktop_llm_unreachable" } else { "no_model_available" })
    }

    let out = {
        schema: $SUMMARY_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: true
        repo: $repo
        slug: $slug
        source: $source
        model_used: $model_used
        latency_ms: $latency_ms
        fallback_reason: $fallback_reason
        unchecked_tasks_count: ($unchecked_tasks | length)
        bullets: $bullets
        summary_text: ($bullets | str join "\n")
        nix_invocations: 0
    }
    if $json { print ($out | to json --indent 2) } else { print $out }
}

def main [] {
    help main
}
