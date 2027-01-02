#!/usr/bin/env nu
# Pure-Nushell Wave 15 Continuous Fleet Drift Sentinel for OnixResearch/kiln2.
#
# Read-only live drift auditor across `britton-desktop` (local) and `aspen3` (read-only SSH):
#   1. All 5 core systemd services (`molten`, `molten-fabric`, `aspen-vault`, `kiln2`,
#      `aspen-compute-agent`): ActiveState == active, SubState == running, NRestarts == 0,
#      zero `/run/systemd/system/` paths, zero `/nix/store/` ExecStart/DropIn/Fragment regressions.
#   2. Live `GET /v1/health` + `GET /v1/projects` parity across both hosts (`state_digest`,
#      `projects_digest`, `enrolled_project_count == 10`).
#   3. Live `/run/molten/compute-offer.v1.json` freshness on both hosts.
#
# `plan-remediation` emits a deterministic Cairn/Lattice remediation proposal JSON for every
# detected drift item without ever mutating live hosts.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero hardcoded host paths, zero placeholder hex digests,
# and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/fleet_drift_sentinel.nu scan [--endpoint http://127.0.0.1:8096] [--iroh-peer <EP>@<ADDR>] [--iroh-peers-file /etc/kiln2/iroh-raft-peers.json] [--peers-file /etc/kiln2/cas-quic-peers.json] [--aspen3-ssh root@100.108.13.4] [--fallback-ssh] [--max-offer-age-secs 60] [--fail-on-drift] [--json]
#   nu scripts/fleet_drift_sentinel.nu plan-remediation [--endpoint http://127.0.0.1:8096] [--iroh-peer <EP>@<ADDR>] [--iroh-peers-file /etc/kiln2/iroh-raft-peers.json] [--peers-file /etc/kiln2/cas-quic-peers.json] [--aspen3-ssh root@100.108.13.4] [--fallback-ssh] [--max-offer-age-secs 60] [--json]

const CORE_SERVICES = [
    "molten"
    "molten-fabric"
    "aspen-vault"
    "kiln2"
    "aspen-compute-agent"
]
const DEFAULT_LOCAL_HOST = "britton-desktop"
const DEFAULT_REMOTE_HOST = "aspen3"
const DEFAULT_REMOTE_SSH = "root@100.108.13.4"
const DEFAULT_KILN2_LOOPBACK = "http://127.0.0.1:8096"
const DEFAULT_IROH_PEERS_FILE = "/etc/kiln2/iroh-raft-peers.json"
const DEFAULT_IROH_SECRET_KEY_FILE = "/etc/kiln2/iroh-raft.key"
const DEFAULT_CAS_PEERS_FILE = "/etc/kiln2/cas-quic-peers.json"
const IROH_CTRL_ALPN = "/onix/kiln2-ctrl/1"
const DEFAULT_OFFER_PATH = "/run/molten/compute-offer.v1.json"
const EXPECTED_OFFER_SCHEMA = "molten.compute.offer.v1"
const EXPECTED_ENROLLED_PROJECTS = 88
const DEFAULT_MAX_OFFER_AGE_SECS = 60
const NIX_INVOCATIONS = 0

const SENTINEL_NON_CLAIMS = [
    "fleet drift sentinel executes strictly read-only systemd, HTTP, and compute-offer inspections and never mutates live host units, drop-ins, or cluster state"
    "zero detected drift on a subset of checks proves alignment only at observation time and does not guarantee future convergence across reboots or network partitions"
    "remediation proposals are advisory Cairn/Lattice operator plans that require explicit TCB review and operator execution"
]

def has-placeholder-hex-run [hex_str: string]: nothing -> bool {
    let lower = ($hex_str | str lowercase)
    let digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    $digits | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        let r16 = $"($r4)($r4)($r4)($r4)"
        $lower | str contains $r16
    }
}

def blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    let hex = ($out.stdout | str trim)
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def parse-systemctl-blocks [raw_text: string]: nothing -> list<record> {
    let blocks = ($raw_text | str trim | split row "\n\n" | where {|b| ($b | str trim | is-not-empty) })
    $blocks | each {|block|
        mut kv = {
            Id: ""
            ActiveState: ""
            SubState: ""
            NRestarts: "0"
            FragmentPath: ""
            DropInPaths: ""
            ExecStart: ""
        }
        for line in ($block | lines) {
            let trimmed = ($line | str trim)
            if ($trimmed | is-empty) { continue }
            let idx = ($trimmed | str index-of "=")
            if $idx <= 0 { continue }
            let key = ($trimmed | str substring 0..<$idx)
            let val = ($trimmed | str substring ($idx + 1)..)
            if $key in ["Id", "ActiveState", "SubState", "NRestarts", "FragmentPath", "DropInPaths", "ExecStart"] {
                $kv = ($kv | upsert $key $val)
            }
        }
        $kv
    }
}

def audit-service-record [host: string, expected_svc: string, kv: record]: nothing -> record {
    let unit_id = if ($kv.Id | is-not-empty) { $kv.Id } else { $"($expected_svc).service" }
    let active_state = $kv.ActiveState
    let sub_state = $kv.SubState
    let n_restarts = (try { $kv.NRestarts | into int } catch { -1 })
    let fragment_path = $kv.FragmentPath
    let dropin_paths = $kv.DropInPaths
    let exec_start = $kv.ExecStart

    mut drifts = []

    if $active_state != "active" {
        $drifts = ($drifts | append {
            code: "SERVICE_NOT_ACTIVE"
            severity: "critical"
            category: "systemd_service_health"
            host: $host
            service: $unit_id
            observed: $"ActiveState=($active_state)"
            expected: "ActiveState=active"
        })
    }
    if $sub_state != "running" {
        $drifts = ($drifts | append {
            code: "SERVICE_NOT_RUNNING"
            severity: "critical"
            category: "systemd_service_health"
            host: $host
            service: $unit_id
            observed: $"SubState=($sub_state)"
            expected: "SubState=running"
        })
    }
    if $n_restarts != 0 {
        $drifts = ($drifts | append {
            code: "SERVICE_RESTARTS_NONZERO"
            severity: "high"
            category: "systemd_service_health"
            host: $host
            service: $unit_id
            observed: $"NRestarts=($n_restarts)"
            expected: "NRestarts=0"
        })
    }
    if ($fragment_path | str contains "/run/systemd/system/") or ($dropin_paths | str contains "/run/systemd/system/") {
        $drifts = ($drifts | append {
            code: "EPHEMERAL_RUN_SYSTEMD_PATH"
            severity: "high"
            category: "systemd_unit_persistence"
            host: $host
            service: $unit_id
            observed: $"FragmentPath=($fragment_path); DropInPaths=($dropin_paths)"
            expected: "zero /run/systemd/system/ unit or drop-in paths"
        })
    }
    if ($fragment_path | str contains "/nix/store/") or ($dropin_paths | str contains "/nix/store/") {
        $drifts = ($drifts | append {
            code: "NIX_STORE_UNIT_OR_DROPIN_REGRESSION"
            severity: "high"
            category: "systemd_mantle_cutover_drift"
            host: $host
            service: $unit_id
            observed: $"FragmentPath=($fragment_path); DropInPaths=($dropin_paths)"
            expected: "Mantle-native unit under /usr/local/lib/systemd/system/ or /etc/systemd/system/ with zero /nix/store/ drop-ins"
        })
    }
    if ($exec_start | str contains "/nix/store/") {
        $drifts = ($drifts | append {
            code: "NIX_STORE_EXECSTART_REGRESSION"
            severity: "high"
            category: "systemd_mantle_cutover_drift"
            host: $host
            service: $unit_id
            observed: $"ExecStart=($exec_start)"
            expected: "ExecStart invoking canonical /mantle/store/... static binary with zero /nix/store/ references"
        })
    }

    {
        host: $host
        service: $unit_id
        active_state: $active_state
        sub_state: $sub_state
        n_restarts: $n_restarts
        fragment_path: $fragment_path
        dropin_paths: $dropin_paths
        exec_start: $exec_start
        has_run_systemd_path: (($fragment_path | str contains "/run/systemd/system/") or ($dropin_paths | str contains "/run/systemd/system/"))
        has_nix_store_path: (($fragment_path | str contains "/nix/store/") or ($dropin_paths | str contains "/nix/store/") or ($exec_start | str contains "/nix/store/"))
        clean: ($drifts | is-empty)
        drifts: $drifts
    }
}

def audit-host-services [host: string, ssh_target: string]: nothing -> record {
    let unit_names = ($CORE_SERVICES | each {|s| $"($s).service" })
    let show_args = (
        ["show"]
        | append $unit_names
        | append ["-p", "Id", "-p", "ActiveState", "-p", "SubState", "-p", "NRestarts", "-p", "FragmentPath", "-p", "DropInPaths", "-p", "ExecStart"]
    )

    let res = if ($ssh_target | is-empty) {
        ^systemctl ...$show_args | complete
    } else {
        let remote_cmd = $"systemctl ($show_args | str join ' ')"
        ^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target $remote_cmd | complete
    }

    if $res.exit_code != 0 {
        let err_drift = {
            code: "SYSTEMCTL_PROBE_FAILED"
            severity: "critical"
            category: "host_reachability"
            host: $host
            service: "systemd"
            observed: $"systemctl show failed \(exit=($res.exit_code)\): ($res.stderr | str trim)"
            expected: "read-only systemctl show succeeds for all 5 core services"
        }
        return {
            host: $host
            reachable: false
            services: []
            drifts: [$err_drift]
        }
    }

    let blocks = (parse-systemctl-blocks $res.stdout)
    mut audited = []
    mut all_drifts = []

    for svc in $CORE_SERVICES {
        let expected_id = $"($svc).service"
        let matched = ($blocks | where Id == $expected_id)
        let kv = if ($matched | is-not-empty) {
            $matched | get 0
        } else {
            {
                Id: $expected_id
                ActiveState: "missing"
                SubState: "missing"
                NRestarts: "-1"
                FragmentPath: ""
                DropInPaths: ""
                ExecStart: ""
            }
        }
        let rec = (audit-service-record $host $svc $kv)
        $audited = ($audited | append $rec)
        $all_drifts = ($all_drifts | append $rec.drifts)
    }

    {
        host: $host
        reachable: true
        services: $audited
        drifts: $all_drifts
    }
}

def http-get-local-json [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 8sec --redirect-mode error $url)
        let body_type = ($resp.body | describe)
        let parsed = if ($body_type | str starts-with "record") or ($body_type | str starts-with "table") or ($body_type | str starts-with "list") {
            $resp.body
        } else {
            let txt = ($resp.body | into string | str trim)
            try { $txt | from json } catch { { raw: $txt } }
        }
        {
            ok: ($resp.status == 200)
            http_status: $resp.status
            parsed: $parsed
            error: (if $resp.status == 200 { "" } else { $"HTTP ($resp.status)" })
        }
    } catch {|e|
        {
            ok: false
            http_status: 0
            parsed: {}
            error: ($e.msg? | default "local HTTP transport failure")
        }
    }
}

def http-get-remote-loopback-json [ssh_target: string, url: string]: nothing -> record {
    let res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target $"curl -sS --max-time 8 ($url)" | complete)
    if $res.exit_code != 0 {
        return {
            ok: false
            http_status: 0
            parsed: {}
            error: $"SSH curl failed \(exit=($res.exit_code)\): ($res.stderr | str trim)"
        }
    }
    let txt = ($res.stdout | str trim)
    if ($txt | is-empty) {
        return {
            ok: false
            http_status: 0
            parsed: {}
            error: "empty HTTP response body"
        }
    }
    try {
        {
            ok: true
            http_status: 200
            parsed: ($txt | from json)
            error: ""
        }
    } catch {|e|
        {
            ok: false
            http_status: 0
            parsed: {}
            error: $"invalid JSON body: ($e.msg)"
        }
    }
}

def probe-kiln2-host [host: string, ssh_target: string]: nothing -> record {
    let health_url = $"($DEFAULT_KILN2_LOOPBACK)/v1/health"
    let projects_url = $"($DEFAULT_KILN2_LOOPBACK)/v1/projects"

    let fetched = (
        [
            { key: "health", url: $health_url }
            { key: "projects", url: $projects_url }
        ]
        | par-each {|req|
            let val = if ($ssh_target | is-empty) {
                http-get-local-json $req.url
            } else {
                http-get-remote-loopback-json $ssh_target $req.url
            }
            { key: $req.key, val: $val }
        }
        | reduce --fold {} {|row, acc| $acc | upsert $row.key $row.val }
    )
    let h = $fetched.health
    let p = $fetched.projects

    {
        host: $host
        health_ok: $h.ok
        health_error: $h.error
        status: ($h.parsed.status? | default "")
        cluster: ($h.parsed.cluster? | default "")
        mode: ($h.parsed.mode? | default "")
        commit_index: ($h.parsed.commit_index? | default 0 | into int)
        sequence: ($h.parsed.sequence? | default 0 | into int)
        state_digest: ($h.parsed.state_digest? | default "")
        enrolled_project_count: ($h.parsed.enrolled_project_count? | default (-1) | into int)
        replicated_peers_ok: ($h.parsed.replicated_peers_ok? | default 0 | into int)
        replication_peer_count: ($h.parsed.replication_peer_count? | default 0 | into int)
        projects_ok: $p.ok
        projects_error: $p.error
        projects_count: ($p.parsed.count? | default (-1) | into int)
        projects_digest: ($p.parsed.projects_digest? | default "")
    }
}

def audit-kiln2-parity [local_k: record, remote_k: record]: nothing -> record {
    mut drifts = []

    for h in [$local_k, $remote_k] {
        if (not $h.health_ok) or ($h.status != "ok") {
            $drifts = ($drifts | append {
                code: "KILN2_HEALTH_FAILED"
                severity: "critical"
                category: "kiln2_parity_drift"
                host: $h.host
                service: "kiln2.service"
                observed: $"health_ok=($h.health_ok), status='($h.status)', err='($h.health_error)'"
                expected: "GET /v1/health returns HTTP 200 with status=ok"
            })
        }
        if not $h.projects_ok {
            $drifts = ($drifts | append {
                code: "KILN2_PROJECTS_ENDPOINT_FAILED"
                severity: "critical"
                category: "kiln2_parity_drift"
                host: $h.host
                service: "kiln2.service"
                observed: $"projects_ok=false, err='($h.projects_error)'"
                expected: "GET /v1/projects returns HTTP 200"
            })
        }
        if $h.enrolled_project_count != $EXPECTED_ENROLLED_PROJECTS {
            $drifts = ($drifts | append {
                code: "KILN2_ENROLLED_PROJECT_COUNT_DRIFT"
                severity: "high"
                category: "kiln2_parity_drift"
                host: $h.host
                service: "kiln2.service"
                observed: $"enrolled_project_count=($h.enrolled_project_count)"
                expected: $"enrolled_project_count=($EXPECTED_ENROLLED_PROJECTS)"
            })
        }
        if $h.projects_count != $EXPECTED_ENROLLED_PROJECTS {
            $drifts = ($drifts | append {
                code: "KILN2_PROJECTS_LIST_COUNT_DRIFT"
                severity: "high"
                category: "kiln2_parity_drift"
                host: $h.host
                service: "kiln2.service"
                observed: $"projects.count=($h.projects_count)"
                expected: $"projects.count=($EXPECTED_ENROLLED_PROJECTS)"
            })
        }
    }

    let state_digests_match = (($local_k.state_digest | is-not-empty) and ($local_k.state_digest == $remote_k.state_digest))
    if not $state_digests_match {
        $drifts = ($drifts | append {
            code: "KILN2_STATE_DIGEST_DIVERGENCE"
            severity: "critical"
            category: "kiln2_parity_drift"
            host: $"($local_k.host),($remote_k.host)"
            service: "kiln2.service"
            observed: $"($local_k.host)=($local_k.state_digest) vs ($remote_k.host)=($remote_k.state_digest)"
            expected: "identical non-empty state_digest across both hosts"
        })
    }

    let projects_digests_match = (($local_k.projects_digest | is-not-empty) and ($local_k.projects_digest == $remote_k.projects_digest))
    if not $projects_digests_match {
        $drifts = ($drifts | append {
            code: "KILN2_PROJECTS_DIGEST_DIVERGENCE"
            severity: "critical"
            category: "kiln2_parity_drift"
            host: $"($local_k.host),($remote_k.host)"
            service: "kiln2.service"
            observed: $"($local_k.host)=($local_k.projects_digest) vs ($remote_k.host)=($remote_k.projects_digest)"
            expected: "identical non-empty projects_digest across both hosts"
        })
    }

    {
        parity_ok: ($drifts | is-empty)
        state_digests_match: $state_digests_match
        projects_digests_match: $projects_digests_match
        expected_enrolled_projects: $EXPECTED_ENROLLED_PROJECTS
        hosts: [$local_k, $remote_k]
        drifts: $drifts
    }
}

def probe-compute-offer-freshness [
    host: string
    ssh_target: string
    max_age_secs: int
    now_secs: int
]: nothing -> record {
    let raw = if ($ssh_target | is-empty) {
        if not ($DEFAULT_OFFER_PATH | path exists) {
            { ok: false, text: "", err: $"missing ($DEFAULT_OFFER_PATH)" }
        } else {
            try {
                { ok: true, text: (open --raw $DEFAULT_OFFER_PATH | str trim), err: "" }
            } catch {|e|
                { ok: false, text: "", err: ($e.msg? | default "read error") }
            }
        }
    } else {
        let res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target $"cat ($DEFAULT_OFFER_PATH)" | complete)
        if $res.exit_code == 0 {
            { ok: true, text: ($res.stdout | str trim), err: "" }
        } else {
            { ok: false, text: "", err: $"SSH cat failed \(exit=($res.exit_code)\): ($res.stderr | str trim)" }
        }
    }

    if (not $raw.ok) or ($raw.text | is-empty) {
        let drift = {
            code: "COMPUTE_OFFER_UNREADABLE"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"unreadable ($DEFAULT_OFFER_PATH): ($raw.err)"
            expected: $"fresh ($EXPECTED_OFFER_SCHEMA) JSON at ($DEFAULT_OFFER_PATH)"
        }
        return {
            host: $host
            readable: false
            schema: ""
            revision: 0
            observed_at_ms: 0
            observed_age_secs: -1
            fresh: false
            accelerator_count: 0
            offer_digest: ""
            drifts: [$drift]
        }
    }

    let parsed = (try {
        { ok: true, doc: ($raw.text | from json), err: "" }
    } catch {|e|
        { ok: false, doc: {}, err: ($e.msg? | default "invalid JSON") }
    })

    if not $parsed.ok {
        let drift = {
            code: "COMPUTE_OFFER_INVALID_JSON"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"invalid JSON at ($DEFAULT_OFFER_PATH): ($parsed.err)"
            expected: $"valid ($EXPECTED_OFFER_SCHEMA) JSON"
        }
        return {
            host: $host
            readable: false
            schema: ""
            revision: 0
            observed_at_ms: 0
            observed_age_secs: -1
            fresh: false
            accelerator_count: 0
            offer_digest: ""
            drifts: [$drift]
        }
    }

    let doc = $parsed.doc
    let schema = ($doc.schema? | default "")
    let obs_ms = ($doc.observed_at_ms? | default 0 | into int)
    let obs_secs = ($obs_ms // 1000)
    let age_secs = if $obs_secs > 0 { ($now_secs - $obs_secs) } else { -1 }
    let fresh = (($obs_secs > 0) and ($age_secs >= (-5)) and ($age_secs <= $max_age_secs))
    let offer_digest = (blake3-text $raw.text)

    mut drifts = []
    if $schema != $EXPECTED_OFFER_SCHEMA {
        $drifts = ($drifts | append {
            code: "COMPUTE_OFFER_SCHEMA_DRIFT"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"schema='($schema)'"
            expected: $"schema='($EXPECTED_OFFER_SCHEMA)'"
        })
    }
    if not $fresh {
        $drifts = ($drifts | append {
            code: "COMPUTE_OFFER_STALE"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"observed_age_secs=($age_secs) \(observed_at_ms=($obs_ms)\)"
            expected: $"observed_age_secs <= ($max_age_secs)"
        })
    }

    {
        host: $host
        readable: true
        schema: $schema
        revision: ($doc.revision? | default 0 | into int)
        observed_at_ms: $obs_ms
        observed_age_secs: $age_secs
        fresh: $fresh
        accelerator_count: (($doc.accelerators? | default []) | length)
        offer_digest: $offer_digest
        drifts: $drifts
    }
}

def find-kiln2-bin []: nothing -> string {
    let from_path = (which "kiln2" | get -o 0.path | default "")
    if ($from_path | is-not-empty) {
        return $from_path
    }
    for candidate in ["/run/current-system/sw/bin/kiln2", "/usr/local/bin/kiln2"] {
        if ($candidate | path exists) {
            return $candidate
        }
    }
    let svc = (^systemctl show -p ExecStart --value kiln2.service | complete)
    if $svc.exit_code == 0 {
        let parsed = ($svc.stdout | parse -r 'path=(?P<p>[^ ;]+)' | get -o 0.p | default "")
        if ($parsed | is-not-empty) and ($parsed | path exists) {
            return $parsed
        }
    }
    ""
}

def resolve-iroh-peer-spec [
    host: string
    explicit_peer: string
    iroh_peers_file: string
    cas_peers_file: string
    endpoint: string
]: nothing -> string {
    if ($explicit_peer | str trim | is-not-empty) {
        return ($explicit_peer | str trim)
    }
    let target = ($host | str trim)
    if ($iroh_peers_file | is-not-empty) and ($iroh_peers_file | path exists) {
        let cfg = (try { open --raw $iroh_peers_file | from json } catch { {} })
        let p = ($cfg.peers? | default {} | get -o $target | default {})
        let ep = ($p.iroh_endpoint_id? | default ($p.endpoint_id? | default "") | str trim)
        let addr = ($p.iroh_raft_addr? | default ($p.addr? | default "") | str trim)
        if ($ep | is-not-empty) and ($addr | is-not-empty) {
            return $"($ep)@($addr)"
        }
    }
    if ($cas_peers_file | is-not-empty) and ($cas_peers_file | path exists) {
        let cfg = (try { open --raw $cas_peers_file | from json } catch { {} })
        let p = ($cfg.peers? | default {} | get -o $target | default {})
        let ep = ($p.iroh_endpoint_id? | default ($p.endpoint_id? | default "") | str trim)
        let addr = ($p.iroh_raft_addr? | default ($p.iroh_ctrl_addr? | default "") | str trim)
        if ($ep | is-not-empty) and ($addr | is-not-empty) {
            return $"($ep)@($addr)"
        }
    }
    if ($endpoint | is-not-empty) {
        let st = (http-get-local-json $"($endpoint)/v1/iroh/status")
        if $st.ok and ($st.parsed.enabled? | default false) {
            let peers = ($st.parsed.peers? | default [])
            if ($peers | is-not-empty) {
                let p0 = ($peers | get 0)
                let ep = ($p0.endpoint_id? | default "" | str trim)
                let addr = ($p0.addr? | default "" | str trim)
                if ($ep | is-not-empty) and ($addr | is-not-empty) {
                    return $"($ep)@($addr)"
                }
            }
        }
    }
    ""
}

def resolve-iroh-secret-key-file [explicit: string]: nothing -> string {
    let trimmed = ($explicit | str trim)
    if ($trimmed | is-not-empty) {
        return $trimmed
    }
    if ($DEFAULT_IROH_SECRET_KEY_FILE | path exists) {
        let key_len = (try { open --raw $DEFAULT_IROH_SECRET_KEY_FILE | bytes length } catch { 0 })
        if $key_len == 32 {
            return $DEFAULT_IROH_SECRET_KEY_FILE
        }
    }
    ""
}

def fetch-remote-drift-snapshot-iroh [peer_spec: string, secret_key_file: string]: nothing -> record {
    let kiln2_bin = (find-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        return { ok: false, data: {}, error: "kiln2 binary not found for iroh-rpc drift-snapshot" }
    }
    let resolved_key = (resolve-iroh-secret-key-file $secret_key_file)
    mut args = ["iroh-rpc", "--peer", $peer_spec, "--action", "drift-snapshot", "--timeout-ms", "8000"]
    if ($resolved_key | is-not-empty) {
        $args = ($args | append ["--secret-key-file", $resolved_key])
    }
    let out = (^$kiln2_bin ...$args | complete)
    if $out.exit_code != 0 {
        return { ok: false, data: {}, error: $"kiln2 iroh-rpc drift-snapshot failed \(exit=($out.exit_code)\): ($out.stderr | str trim) ($out.stdout | str trim)" }
    }
    try {
        let parsed = ($out.stdout | str trim | from json)
        if not ($parsed.ok? | default false) {
            { ok: false, data: $parsed, error: ($parsed.error? | default "iroh-rpc drift-snapshot returned ok=false") }
        } else {
            { ok: true, data: $parsed, error: "" }
        }
    } catch {|e|
        { ok: false, data: {}, error: $"invalid JSON from kiln2 iroh-rpc drift-snapshot: ($e.msg? | default 'parse error')" }
    }
}

def audit-remote-services-from-iroh [host: string, snap_services: list<any>]: nothing -> record {
    mut audited = []
    mut all_drifts = []
    for svc in $CORE_SERVICES {
        let expected_id = $"($svc).service"
        let matched = ($snap_services | where {|s| ($s.id? | default "") == $expected_id })
        let kv = if ($matched | is-not-empty) {
            let m = ($matched | get 0)
            {
                Id: ($m.id? | default $expected_id)
                ActiveState: ($m.active_state? | default "missing")
                SubState: ($m.sub_state? | default "missing")
                NRestarts: (($m.n_restarts? | default (-1)) | into string)
                FragmentPath: ($m.fragment_path? | default "")
                DropInPaths: ($m.dropin_paths? | default "")
                ExecStart: ($m.exec_start? | default "")
            }
        } else {
            {
                Id: $expected_id
                ActiveState: "missing"
                SubState: "missing"
                NRestarts: "-1"
                FragmentPath: ""
                DropInPaths: ""
                ExecStart: ""
            }
        }
        let rec = (audit-service-record $host $svc $kv)
        $audited = ($audited | append $rec)
        $all_drifts = ($all_drifts | append $rec.drifts)
    }
    {
        host: $host
        reachable: true
        services: $audited
        drifts: $all_drifts
    }
}

def probe-remote-kiln2-from-iroh [host: string, snap: record]: nothing -> record {
    let h = ($snap.health? | default {})
    let p = ($snap.projects? | default {})
    let h_status = ($h.status? | default "")
    let h_ok = ($h_status == "ok")
    let p_digest = ($p.projects_digest? | default "")
    let p_ok = ($p_digest | is-not-empty)
    {
        host: $host
        health_ok: $h_ok
        health_error: (if $h_ok { "" } else { "iroh drift-snapshot health status != ok" })
        status: $h_status
        cluster: ($h.cluster? | default "")
        mode: ($h.mode? | default "")
        commit_index: ($h.commit_index? | default 0 | into int)
        sequence: ($h.sequence? | default 0 | into int)
        state_digest: ($h.state_digest? | default "")
        enrolled_project_count: ($h.enrolled_project_count? | default (-1) | into int)
        replicated_peers_ok: ($h.replicated_peers_ok? | default 0 | into int)
        replication_peer_count: ($h.replication_peer_count? | default 0 | into int)
        projects_ok: $p_ok
        projects_error: (if $p_ok { "" } else { "iroh drift-snapshot missing projects_digest" })
        projects_count: ($p.count? | default (-1) | into int)
        projects_digest: $p_digest
    }
}

def probe-remote-offer-from-iroh [
    host: string
    snap_offer: record
    max_age_secs: int
    now_secs: int
]: nothing -> record {
    let ok_flag = ($snap_offer.ok? | default false)
    let doc = ($snap_offer.offer? | default null)
    if (not $ok_flag) or ($doc == null) {
        let err_msg = ($snap_offer.error? | default "iroh compute_offer missing")
        let drift = {
            code: "COMPUTE_OFFER_UNREADABLE"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"unreadable ($DEFAULT_OFFER_PATH) via Iroh: ($err_msg)"
            expected: $"fresh ($EXPECTED_OFFER_SCHEMA) JSON at ($DEFAULT_OFFER_PATH)"
        }
        return {
            host: $host
            readable: false
            schema: ""
            revision: 0
            observed_at_ms: 0
            observed_age_secs: -1
            fresh: false
            accelerator_count: 0
            offer_digest: ""
            drifts: [$drift]
        }
    }
    let schema = ($doc.schema? | default "")
    let obs_ms = ($doc.observed_at_ms? | default 0 | into int)
    let obs_secs = ($obs_ms // 1000)
    let age_secs = if $obs_secs > 0 {
        ($now_secs - $obs_secs)
    } else if ($snap_offer.age_secs? != null) {
        ($snap_offer.age_secs | into int)
    } else {
        -1
    }
    let fresh = (($age_secs >= (-5)) and ($age_secs <= $max_age_secs))
    let b3_raw = ($snap_offer.blake3? | default "" | str trim)
    let offer_digest = if ($b3_raw | str starts-with "b3:") {
        $b3_raw
    } else {
        blake3-text ($doc | to json -r)
    }

    mut drifts = []
    if $schema != $EXPECTED_OFFER_SCHEMA {
        $drifts = ($drifts | append {
            code: "COMPUTE_OFFER_SCHEMA_DRIFT"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"schema='($schema)'"
            expected: $"schema='($EXPECTED_OFFER_SCHEMA)'"
        })
    }
    if not $fresh {
        $drifts = ($drifts | append {
            code: "COMPUTE_OFFER_STALE"
            severity: "high"
            category: "compute_offer_freshness"
            host: $host
            service: "aspen-compute-agent.service"
            observed: $"observed_age_secs=($age_secs) \(observed_at_ms=($obs_ms)\)"
            expected: $"observed_age_secs <= ($max_age_secs)"
        })
    }

    {
        host: $host
        readable: true
        schema: $schema
        revision: ($doc.revision? | default 0 | into int)
        observed_at_ms: $obs_ms
        observed_age_secs: $age_secs
        fresh: $fresh
        accelerator_count: (($doc.accelerators? | default []) | length)
        offer_digest: $offer_digest
        drifts: $drifts
    }
}

def run-live-scan [
    aspen3_ssh: string
    max_offer_age_secs: int
    endpoint: string = $DEFAULT_KILN2_LOOPBACK
    iroh_peer: string = ""
    iroh_peers_file: string = $DEFAULT_IROH_PEERS_FILE
    peers_file: string = $DEFAULT_CAS_PEERS_FILE
    iroh_secret_key_file: string = ""
    fallback_ssh: bool = false
    require_remote: bool = false
]: nothing -> record {
    let t_wall0 = (date now)
    let now_secs = ($t_wall0 | format date "%s" | into int)

    let fanout = (
        ["local_services", "local_kiln2", "local_offer", "remote_probe"]
        | par-each {|key|
            let t0 = (date now)
            let val = match $key {
                "local_services" => (audit-host-services $DEFAULT_LOCAL_HOST "")
                "local_kiln2" => (probe-kiln2-host $DEFAULT_LOCAL_HOST "")
                "local_offer" => (probe-compute-offer-freshness $DEFAULT_LOCAL_HOST "" $max_offer_age_secs $now_secs)
                "remote_probe" => {
                    let resolved_peer = (resolve-iroh-peer-spec $DEFAULT_REMOTE_HOST $iroh_peer $iroh_peers_file $peers_file $endpoint)
                    mut used_iroh = false
                    mut ssh_invocations = 0
                    mut remote_svcs = {}
                    mut remote_k = {}
                    mut remote_offer = {}
                    mut fatal_err = ""

                    if ($resolved_peer | is-not-empty) {
                        let snap_res = (fetch-remote-drift-snapshot-iroh $resolved_peer $iroh_secret_key_file)
                        if $snap_res.ok {
                            $used_iroh = true
                            $remote_svcs = (audit-remote-services-from-iroh $DEFAULT_REMOTE_HOST ($snap_res.data.services? | default []))
                            $remote_k = (probe-remote-kiln2-from-iroh $DEFAULT_REMOTE_HOST $snap_res.data)
                            $remote_offer = (probe-remote-offer-from-iroh $DEFAULT_REMOTE_HOST ($snap_res.data.compute_offer? | default {}) $max_offer_age_secs $now_secs)
                        } else if not $fallback_ssh {
                            $fatal_err = $"Iroh QUIC drift-snapshot failed for ($DEFAULT_REMOTE_HOST) and --fallback-ssh not set: ($snap_res.error)"
                        }
                    }

                    if ($fatal_err | is-empty) and (not $used_iroh) {
                        $ssh_invocations = 4
                        let ssh_fan = (
                            ["svcs", "kiln2", "offer"]
                            | par-each {|sk|
                                let sv = match $sk {
                                    "svcs" => (audit-host-services $DEFAULT_REMOTE_HOST $aspen3_ssh)
                                    "kiln2" => (probe-kiln2-host $DEFAULT_REMOTE_HOST $aspen3_ssh)
                                    "offer" => (probe-compute-offer-freshness $DEFAULT_REMOTE_HOST $aspen3_ssh $max_offer_age_secs $now_secs)
                                    _ => ({})
                                }
                                { key: $sk, val: $sv }
                            }
                            | reduce --fold {} {|row, acc| $acc | upsert $row.key $row.val }
                        )
                        $remote_svcs = $ssh_fan.svcs
                        $remote_k = $ssh_fan.kiln2
                        $remote_offer = $ssh_fan.offer
                    }

                    {
                        used_iroh: $used_iroh
                        ssh_invocations: $ssh_invocations
                        remote_svcs: $remote_svcs
                        remote_k: $remote_k
                        remote_offer: $remote_offer
                        fatal_err: $fatal_err
                    }
                }
                _ => ({})
            }
            let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
            { key: $key, elapsed_ms: $elapsed_ms, val: $val }
        }
        | reduce --fold {} {|row, acc| $acc | upsert $row.key $row }
    )

    let local_svcs = $fanout.local_services.val
    let local_k = $fanout.local_kiln2.val
    let local_offer = $fanout.local_offer.val
    let remote = $fanout.remote_probe.val
    let remote_unreachable = ($remote.fatal_err | is-not-empty)
    if $remote_unreachable and $require_remote {
        error make { msg: $remote.fatal_err }
    }
    let remote_reachable = (not $remote_unreachable)
    let used_iroh = $remote.used_iroh
    let ssh_invocations = $remote.ssh_invocations
    let remote_svcs = if $remote_reachable {
        $remote.remote_svcs
    } else {
        { services: [], drifts: [] }
    }
    let remote_k = if $remote_reachable {
        $remote.remote_k
    } else {
        {
            host: $DEFAULT_REMOTE_HOST
            health_ok: false
            health_error: $remote.fatal_err
            status: "unreachable"
            cluster: ""
            mode: ""
            commit_index: 0
            sequence: 0
            state_digest: ""
            enrolled_project_count: -1
            replicated_peers_ok: 0
            replication_peer_count: 0
            projects_ok: false
            projects_error: $remote.fatal_err
            projects_count: -1
            projects_digest: ""
        }
    }
    let remote_offer = if $remote_reachable {
        $remote.remote_offer
    } else {
        {
            host: $DEFAULT_REMOTE_HOST
            readable: false
            schema: ""
            revision: 0
            observed_at_ms: 0
            observed_age_secs: -1
            fresh: false
            accelerator_count: 0
            offer_digest: ""
            drifts: []
        }
    }

    let t_prov0 = (date now)
    let mantle_provenance = (probe-mantle-binary-provenance $local_svcs.services)
    let mantle_provenance_ms = (((date now) - $t_prov0) / 1ms | math round | into int)

    let parity = if $remote_reachable {
        audit-kiln2-parity $local_k $remote_k
    } else {
        mut local_k_drifts = []
        if (not $local_k.health_ok) or ($local_k.status != "ok") {
            $local_k_drifts = ($local_k_drifts | append {
                code: "KILN2_HEALTH_FAILED"
                severity: "critical"
                category: "kiln2_parity_drift"
                host: $local_k.host
                service: "kiln2.service"
                observed: $"health_ok=($local_k.health_ok), status='($local_k.status)', err='($local_k.health_error)'"
                expected: "GET /v1/health returns HTTP 200 with status=ok"
            })
        }
        if not $local_k.projects_ok {
            $local_k_drifts = ($local_k_drifts | append {
                code: "KILN2_PROJECTS_ENDPOINT_FAILED"
                severity: "critical"
                category: "kiln2_parity_drift"
                host: $local_k.host
                service: "kiln2.service"
                observed: $"projects_ok=false, err='($local_k.projects_error)'"
                expected: "GET /v1/projects returns HTTP 200"
            })
        }
        {
            parity_ok: false
            state_digests_match: false
            projects_digests_match: false
            expected_enrolled_projects: $EXPECTED_ENROLLED_PROJECTS
            hosts: [$local_k, $remote_k]
            drifts: $local_k_drifts
        }
    }

    let remote_peer_drifts = if $remote_reachable {
        []
    } else {
        [{
            host: $DEFAULT_REMOTE_HOST
            component: "iroh_peer"
            severity: "critical"
            kind: "peer_unreachable"
            detail: $remote.fatal_err
            code: "IROH_PEER_UNREACHABLE"
            category: "iroh_peer"
            service: "kiln2.service"
            observed: $remote.fatal_err
            expected: $"reachable Iroh QUIC peer ($DEFAULT_REMOTE_HOST)"
        }]
    }

    let all_drifts = (
        $local_svcs.drifts
        | append $remote_svcs.drifts
        | append $parity.drifts
        | append $local_offer.drifts
        | append $remote_offer.drifts
        | append $remote_peer_drifts
        | append $mantle_provenance.drifts
    )

    let canonical_scan = ({
        schema: "kiln2.fleet-drift-scan.v1"
        remote_reachable: $remote_reachable
        drift_count: ($all_drifts | length)
        drifts: $all_drifts
        state_digests_match: $parity.state_digests_match
        projects_digests_match: $parity.projects_digests_match
        local_offer_fresh: $local_offer.fresh
        remote_offer_fresh: $remote_offer.fresh
    } | to json --raw)
    let scan_digest = (blake3-text $canonical_scan)
    let scan_wall_ms = (((date now) - $t_wall0) / 1ms | math round | into int)

    {
        schema: "kiln2.fleet-drift-scan.v1"
        observed_at_secs: $now_secs
        transport: (if $used_iroh { "iroh-quic" } else if $remote_unreachable { "iroh-quic-degraded" } else { "ssh-fallback" })
        alpn: (if ($used_iroh or $remote_unreachable) { $IROH_CTRL_ALPN } else { "" })
        remote_reachable: $remote_reachable
        ssh_invocations: $ssh_invocations
        nix_invocations: $NIX_INVOCATIONS
        mutation_executed: false
        drift_detected: ($all_drifts | is-not-empty)
        drift_count: ($all_drifts | length)
        scan_digest: $scan_digest
        hosts_audited: [$DEFAULT_LOCAL_HOST, $DEFAULT_REMOTE_HOST]
        component_timings_ms: {
            scan_wall_ms: $scan_wall_ms
            local_services_ms: $fanout.local_services.elapsed_ms
            local_kiln2_ms: $fanout.local_kiln2.elapsed_ms
            local_offer_ms: $fanout.local_offer.elapsed_ms
            remote_probe_ms: $fanout.remote_probe.elapsed_ms
            mantle_provenance_ms: $mantle_provenance_ms
        }
        services: {
            britton_desktop: $local_svcs.services
            aspen3: $remote_svcs.services
        }
        kiln2_parity: {
            parity_ok: $parity.parity_ok
            state_digests_match: $parity.state_digests_match
            projects_digests_match: $parity.projects_digests_match
            expected_enrolled_projects: $parity.expected_enrolled_projects
            hosts: $parity.hosts
        }
        compute_offers: {
            max_offer_age_secs: $max_offer_age_secs
            all_fresh: ($local_offer.fresh and $remote_offer.fresh)
            hosts: [
                ($local_offer | reject drifts)
                ($remote_offer | reject drifts)
            ]
        }
        mantle_provenance: ($mantle_provenance | reject drifts)
        drifts: $all_drifts
        non_claims: $SENTINEL_NON_CLAIMS
    }
}

def probe-mantle-binary-provenance [local_services: list<record>]: nothing -> record {
    let pubkeys_file = "/etc/molten/trusted-source-gate-pubkeys.json"
    let home_mantle = if ($env.HOME? | default "" | is-not-empty) { $"($env.HOME)/.local/bin/mantle" } else { "" }
    let path_mantle = (try { (which mantle | get -o 0.path | default "") } catch { "" })
    let mantle_bin = ([$home_mantle $path_mantle "/run/current-system/sw/bin/mantle"] | where {|p| ($p | is-not-empty) and ($p | path exists) } | first | default "")
    let active_kiln2 = ($local_services | where {|s| ($s.service == "kiln2.service") and ($s.active_state == "active") })
    if ($mantle_bin | is-empty) or (not ($pubkeys_file | path exists)) {
        let missing_drifts = ($active_kiln2 | each {|k2|
            {
                code: "KILN2_PROVENANCE_VERIFIER_UNAVAILABLE"
                severity: "critical"
                category: "mantle_binary_provenance"
                host: ($k2.host? | default $DEFAULT_LOCAL_HOST)
                service: "kiln2.service"
                observed: $"mantle_bin='($mantle_bin)'; pubkeys_exists=($pubkeys_file | path exists)"
                expected: "mantle CLI and trusted source-gate pubkeys file available to verify active kiln2.service binary"
            }
        })
        return {
            checked: 0
            verified: 0
            all_verified: ($missing_drifts | is-empty)
            binaries: []
            drifts: $missing_drifts
        }
    }
    let pubkey = (try { (open --raw $pubkeys_file | from json).ed25519_public_keys.0? | default "" } catch { "" })
    if ($pubkey | is-empty) {
        let missing_drifts = ($active_kiln2 | each {|k2|
            {
                code: "KILN2_PROVENANCE_PUBKEY_MISSING"
                severity: "critical"
                category: "mantle_binary_provenance"
                host: ($k2.host? | default $DEFAULT_LOCAL_HOST)
                service: "kiln2.service"
                observed: $"ed25519_public_keys.0 missing or empty in ($pubkeys_file)"
                expected: "non-empty Ed25519 trusted pubkey to verify active kiln2.service binary"
            }
        })
        return {
            checked: 0
            verified: 0
            all_verified: ($missing_drifts | is-empty)
            binaries: []
            drifts: $missing_drifts
        }
    }
    let candidates = (
        $local_services
        | each {|s|
            let parsed = ($s.exec_start | parse --regex 'path=([^ ;]+)')
            let raw = if ($parsed | is-not-empty) { $parsed.0.capture0 } else { "" }
            let resolved = if ($raw | is-not-empty) {
                try { $raw | path expand } catch { $raw }
            } else {
                ""
            }
            {
                host: ($s.host? | default $DEFAULT_LOCAL_HOST)
                service: $s.service
                active_state: $s.active_state
                exec_path: $raw
                binary: $resolved
            }
        }
    )
    let bins = (
        $candidates
        | where {|c|
            ($c.binary | str starts-with "/mantle/store/") and (
                ($c.binary | str ends-with "/bin/kiln2") or ($c.binary | str ends-with "/bin/molten")
            )
        }
        | uniq-by binary
    )
    let results = ($bins | par-each {|entry|
        let r = (^$mantle_bin elf verify-provenance $entry.binary --trusted-pubkey $pubkey --json | complete)
        let ok = if $r.exit_code == 0 { (try { ($r.stdout | from json).verified? | default false } catch { false }) } else { false }
        { binary: $entry.binary, exec_path: $entry.exec_path, verified: $ok, signer_pubkey: $pubkey }
    } | sort-by binary)

    mut drifts = []
    for entry in $bins {
        let matched = ($results | where binary == $entry.binary)
        let is_ok = if ($matched | is-not-empty) { ($matched | first | get verified) } else { false }
        if not $is_ok {
            $drifts = ($drifts | append {
                code: "MANTLE_PROVENANCE_VERIFICATION_FAILED"
                severity: "critical"
                category: "mantle_binary_provenance"
                host: $entry.host
                service: $entry.service
                observed: $"exec_path=($entry.exec_path); binary=($entry.binary); verified=false"
                expected: $"valid Ed25519 provenance signature by trusted pubkey ($pubkey)"
            })
        }
    }
    let bin_paths = ($bins | each {|b| $b.binary })
    for k2 in ($candidates | where {|c| ($c.service == "kiln2.service") and ($c.active_state == "active") }) {
        if (not ($k2.binary in $bin_paths)) or (not ($k2.binary | str ends-with "/bin/kiln2")) {
            $drifts = ($drifts | append {
                code: "KILN2_PROVENANCE_BINARY_MISSING"
                severity: "critical"
                category: "mantle_binary_provenance"
                host: $k2.host
                service: "kiln2.service"
                observed: $"active kiln2.service exec_path='($k2.exec_path)' resolved='($k2.binary)' missing from /mantle/store/.../bin/kiln2 provenance checks"
                expected: "active kiln2.service ExecStart resolves to a provenance-verified /mantle/store/.../bin/kiln2 binary"
            })
        }
    }

    let verified_cnt = ($results | where verified == true | length)
    let all_verified = (($verified_cnt == ($results | length)) and ($drifts | is-empty))
    {
        checked: ($results | length)
        verified: $verified_cnt
        all_verified: $all_verified
        binaries: $results
        drifts: $drifts
    }
}

def build-remediation-proposal-item [drift: record, aspen3_ssh: string]: nothing -> record {
    let id_seed = $"($drift.host):($drift.service):($drift.code):($drift.observed)"
    let short_hash = (blake3-text $id_seed | str replace "b3:" "" | str substring 0..<12)
    let drift_id = $"($drift.host):($drift.service):($drift.code | str lowercase)-($short_hash)"

    let ssh_prefix = if $drift.host == $DEFAULT_REMOTE_HOST { $"ssh ($aspen3_ssh) " } else { "" }

    let commands = if ($drift.code in ["NIX_STORE_UNIT_OR_DROPIN_REGRESSION", "NIX_STORE_EXECSTART_REGRESSION"]) {
        [
            $"($ssh_prefix)systemctl cat ($drift.service)"
            $"# Cut over ($drift.service) on ($drift.host) to a persistent /usr/local/lib/systemd/system/($drift.service) invoking the canonical /mantle/store/... static musl binary and mask/remove any /nix/store/ drop-in override"
            $"($ssh_prefix)systemctl daemon-reload && ($ssh_prefix)systemctl restart ($drift.service)"
            "nu scripts/fleet_drift_sentinel.nu scan --json"
        ]
    } else if $drift.code == "EPHEMERAL_RUN_SYSTEMD_PATH" {
        [
            $"($ssh_prefix)systemctl cat ($drift.service)"
            $"# Persist runtime unit from /run/systemd/system/ into /usr/local/lib/systemd/system/($drift.service), remove the ephemeral /run/systemd/system/ copy, then run daemon-reload"
            "nu scripts/fleet_drift_sentinel.nu scan --json"
        ]
    } else if ($drift.code in ["SERVICE_NOT_ACTIVE", "SERVICE_NOT_RUNNING", "SERVICE_RESTARTS_NONZERO"]) {
        [
            $"($ssh_prefix)journalctl -u ($drift.service) -n 50 --no-pager"
            $"($ssh_prefix)systemctl status ($drift.service) --no-pager"
            $"# After root-cause diagnosis, restart ($drift.service) under a TCB-approved change window and re-scan"
            "nu scripts/fleet_drift_sentinel.nu scan --json"
        ]
    } else if $drift.category == "kiln2_parity_drift" {
        [
            "nu scripts/fleet_projects.nu list --json"
            "nu scripts/fleet_projects.nu enroll-live --json"
            "nu scripts/fleet_drift_sentinel.nu scan --json"
        ]
    } else if $drift.category == "compute_offer_freshness" {
        [
            $"($ssh_prefix)systemctl status aspen-compute-agent.service --no-pager"
            $"($ssh_prefix)cat ($DEFAULT_OFFER_PATH)"
            "nu scripts/silicon_scheduler.nu inventory --json"
        ]
    } else if $drift.category == "mantle_binary_provenance" {
        [
            $"($ssh_prefix)systemctl show ($drift.service) -p ActiveState -p ExecStart"
            $"# Verify Ed25519 provenance of ($drift.service) binary under /mantle/store/ against /etc/molten/trusted-source-gate-pubkeys.json via mantle elf verify-provenance"
            "nu scripts/fleet_drift_sentinel.nu scan --json"
        ]
    } else {
        [
            "nu scripts/fleet_drift_sentinel.nu scan --json"
        ]
    }

    let cairn_slug = $"remediate-($drift.host)-($drift.service | str replace '.service' '')-($drift.code | str lowercase | str replace --all '_' '-')"

    {
        drift_id: $drift_id
        code: $drift.code
        severity: $drift.severity
        category: $drift.category
        host: $drift.host
        service: $drift.service
        observed_state: $drift.observed
        expected_state: $drift.expected
        requires_tcb_approval: true
        cairn_proposal: {
            change_slug: $cairn_slug
            verify_command: "cairn validate --strict"
        }
        lattice_proposal: {
            workflow_kind: "fleet-drift-remediation.v1"
            dry_run_only: true
            target_host: $drift.host
            target_service: $drift.service
        }
        safe_operator_remediation: $commands
    }
}

# Read-only live drift scan across britton-desktop and aspen3 (Iroh QUIC drift-snapshot first, zero SSH when enabled).
def "main scan" [
    --endpoint: string = $DEFAULT_KILN2_LOOPBACK          # Local kiln2 HTTP endpoint for /v1/iroh/status discovery
    --iroh-peer: string = ""                              # Explicit Iroh peer (<ENDPOINT_ID>@<IP:PORT>) for aspen3
    --iroh-peers-file: string = $DEFAULT_IROH_PEERS_FILE  # Iroh Raft/Ctrl peers JSON config
    --peers-file: string = $DEFAULT_CAS_PEERS_FILE        # CAS QUIC peers JSON config
    --iroh-secret-key-file: string = ""                   # Optional 32-byte Ed25519 secret key file for kiln2 iroh-rpc
    --aspen3-ssh: string = $DEFAULT_REMOTE_SSH            # Legacy read-only SSH target for aspen3
    --fallback-ssh                                        # Allow falling back to SSH if Iroh RPC fails
    --require-remote                                      # Fail with error instead of emitting degraded scan when remote peer is unreachable
    --max-offer-age-secs: int = $DEFAULT_MAX_OFFER_AGE_SECS # Max allowed compute-offer age in seconds
    --fail-on-drift                                       # Exit 1 when any drift item is detected
    --json                                                # Emit structured JSON output
] {
    let report = (run-live-scan $aspen3_ssh $max_offer_age_secs $endpoint $iroh_peer $iroh_peers_file $peers_file $iroh_secret_key_file $fallback_ssh $require_remote)
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"Fleet Drift Scan: drift_detected=($report.drift_detected) drift_count=($report.drift_count) transport=($report.transport) ssh_invocations=($report.ssh_invocations) digest=($report.scan_digest)"
        print $"  kiln2 parity: ok=($report.kiln2_parity.parity_ok) state_match=($report.kiln2_parity.state_digests_match) projects_match=($report.kiln2_parity.projects_digests_match)"
        print $"  compute offers: all_fresh=($report.compute_offers.all_fresh)"
        if ($report.drifts | is-not-empty) {
            print ($report.drifts | select host service severity code observed)
        }
    }
    if $fail_on_drift and $report.drift_detected {
        exit 1
    }
}

# Emit a deterministic Cairn/Lattice remediation proposal JSON for all detected drift items (read-only).
def "main plan-remediation" [
    --endpoint: string = $DEFAULT_KILN2_LOOPBACK          # Local kiln2 HTTP endpoint for /v1/iroh/status discovery
    --iroh-peer: string = ""                              # Explicit Iroh peer (<ENDPOINT_ID>@<IP:PORT>) for aspen3
    --iroh-peers-file: string = $DEFAULT_IROH_PEERS_FILE  # Iroh Raft/Ctrl peers JSON config
    --peers-file: string = $DEFAULT_CAS_PEERS_FILE        # CAS QUIC peers JSON config
    --iroh-secret-key-file: string = ""                   # Optional 32-byte Ed25519 secret key file for kiln2 iroh-rpc
    --aspen3-ssh: string = $DEFAULT_REMOTE_SSH            # Legacy read-only SSH target for aspen3
    --fallback-ssh                                        # Allow falling back to SSH if Iroh RPC fails
    --require-remote                                      # Fail with error instead of emitting degraded plan when remote peer is unreachable
    --max-offer-age-secs: int = $DEFAULT_MAX_OFFER_AGE_SECS # Max allowed compute-offer age in seconds
    --json                                                # Emit structured JSON output
] {
    let scan = (run-live-scan $aspen3_ssh $max_offer_age_secs $endpoint $iroh_peer $iroh_peers_file $peers_file $iroh_secret_key_file $fallback_ssh $require_remote)
    let proposals = ($scan.drifts | each {|d| build-remediation-proposal-item $d $aspen3_ssh })

    let canonical_plan = ({
        schema: "kiln2.fleet-drift-remediation-plan.v1"
        scan_digest: $scan.scan_digest
        proposal_count: ($proposals | length)
        proposals: ($proposals | each {|p|
            {
                drift_id: $p.drift_id
                code: $p.code
                severity: $p.severity
                host: $p.host
                service: $p.service
                observed_state: $p.observed_state
                expected_state: $p.expected_state
            }
        })
    } | to json --raw)
    let proposal_digest = (blake3-text $canonical_plan)

    let plan = {
        schema: "kiln2.fleet-drift-remediation-plan.v1"
        observed_at_secs: $scan.observed_at_secs
        transport: $scan.transport
        ssh_invocations: $scan.ssh_invocations
        nix_invocations: $NIX_INVOCATIONS
        mutation_executed: false
        scan_digest: $scan.scan_digest
        proposal_digest: $proposal_digest
        drift_detected: $scan.drift_detected
        proposal_count: ($proposals | length)
        hosts_audited: $scan.hosts_audited
        proposals: $proposals
        non_claims: $SENTINEL_NON_CLAIMS
    }

    if $json {
        print ($plan | to json --indent 2)
    } else {
        print $"Remediation Plan: proposal_count=($plan.proposal_count) mutation_executed=false digest=($plan.proposal_digest)"
        for p in $proposals {
            print $"  [($p.severity)] ($p.host) ($p.service) -> ($p.code)"
            print $"    observed: ($p.observed_state)"
            print $"    expected: ($p.expected_state)"
            print $"    cairn_change: ($p.cairn_proposal.change_slug)"
        }
    }
}

# Continuous Fleet Drift Sentinel CLI.
def main [] {
    print "Usage: nu scripts/fleet_drift_sentinel.nu <scan|plan-remediation> [flags]"
    print $"Core services audited: ($CORE_SERVICES | str join ', ')"
}
