#!/usr/bin/env nu
# Comprehensive zero-mock live feature & self-host verification harness for kiln2.
#
# Executes 13 structured live feature suites (F1-F13) against the running kiln2
# leader, UDS socket, and repository, checking both positive and negative-deny
# invariants, unconditionally releasing any temporary probe claims, and emitting
# a deterministic BLAKE3-sealed kiln2.self-host-verify.v1 JSON receipt anchored
# in the local CA store.

const RECEIPT_SCHEMA = "kiln2.self-host-verify.v1"
const TRACE_ID_PROBE = "46464646464646464646464646464646"
const TRACEPARENT_PROBE = "00-46464646464646464646464646464646-0102030405060708-01"

def blake3-hex [text: string]: nothing -> string {
    let out = ($text | ^b3sum --num-threads 1 --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    $out.stdout | str trim
}

def blake3-bin-hex [bytes: binary]: nothing -> string {
    let out = ($bytes | ^b3sum --num-threads 1 --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    $out.stdout | str trim
}

def blake3-text [text: string]: nothing -> string {
    $"b3:(blake3-hex $text)"
}

def parse-headers [raw: string]: nothing -> record {
    mut hdrs = {}
    for line in ($raw | lines) {
        let trimmed = ($line | str trim)
        if ($trimmed | str contains ":") {
            let parts = ($trimmed | split row -n 2 ":")
            if ($parts | length) == 2 {
                let k = ($parts | get 0 | str trim | str lowercase)
                let v = ($parts | get 1 | str trim)
                $hdrs = ($hdrs | upsert $k $v)
            }
        }
    }
    $hdrs
}

def http-call [
    method: string
    url: string
    --socket: string = ""
    --body: string = ""
    --content-type: string = "application/json"
    --headers: list<string> = []
    --binary
]: nothing -> record {
    let hdr_file = (mktemp -t kiln2-shv-hdr-XXXXXX)
    let body_file = (mktemp -t kiln2-shv-body-XXXXXX)
    mut args = ["-sS" "-X" $method "-D" $hdr_file "-o" $body_file "-w" "%{http_code}"]
    if ($socket | is-not-empty) {
        $args = ($args | append ["--unix-socket" $socket])
    }
    for h in $headers {
        $args = ($args | append ["-H" $h])
    }
    if ($body | is-not-empty) {
        $args = ($args | append ["-H" $"Content-Type: ($content_type)" "--data-binary" $body])
    }
    $args = ($args | append [$url])

    let result = (try {
        let out = (^curl ...$args | complete)
        let code = if $out.exit_code == 0 {
            try { $out.stdout | str trim | into int } catch { 0 }
        } else {
            0
        }
        let raw_hdr = (try { open --raw $hdr_file | decode utf-8 } catch { "" })
        let hdrs = (parse-headers $raw_hdr)
        let raw_body = if $binary {
            try { open --raw $body_file } catch { 0x[] }
        } else {
            try { open --raw $body_file | decode utf-8 } catch { "" }
        }
        {
            exit_code: $out.exit_code
            status: $code
            headers: $hdrs
            body: $raw_body
            stderr: ($out.stderr | str trim)
        }
    } catch {|e|
        {
            exit_code: 1
            status: 0
            headers: {}
            body: (if $binary { 0x[] } else { "" })
            stderr: ($e.msg? | default ($e | to text))
        }
    })

    try { rm -f $hdr_file } catch { null }
    try { rm -f $body_file } catch { null }
    $result
}

def try-parse-json [text: string]: nothing -> any {
    try { $text | from json } catch { null }
}

def run-check [id: string, feature: string, work: closure]: nothing -> record {
    let t0 = (date now)
    let outcome = (try {
        do $work
    } catch {|e|
        { passed: false, detail: $"exception: ($e.msg? | default ($e | to text))" }
    })
    let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
    {
        id: $id
        feature: $feature
        passed: ($outcome.passed? | default false)
        detail: ($outcome.detail? | default "")
        elapsed_ms: $elapsed_ms
    }
}

def check-f1 [ep: string]: nothing -> record {
    mut errs = []

    let h = (http-call "GET" $"($ep)/v1/health")
    let hj = (try-parse-json $h.body)
    if $h.status != 200 or $hj == null {
        $errs = ($errs | append $"health http=($h.status)")
    } else {
        if ($hj.status? | default "") != "ok" { $errs = ($errs | append "health.status!=ok") }
        if ($hj.actor_wasm_verified? | default false) != true { $errs = ($errs | append "actor_wasm_verified!=true") }
        if ($hj.vault_secrets_backed? | default false) != true { $errs = ($errs | append "vault_secrets_backed!=true") }
        if ($hj.redb_durable? | default false) != true { $errs = ($errs | append "redb_durable!=true") }
    }

    let ir = (http-call "GET" $"($ep)/v1/iroh/status")
    let irj = (try-parse-json $ir.body)
    if $ir.status != 200 or $irj == null {
        $errs = ($errs | append $"iroh http=($ir.status)")
    } else {
        if ($irj.strict_pq_kex? | default false) != true { $errs = ($errs | append "strict_pq_kex!=true") }
        if ($irj.pq_kex_enabled? | default false) != true { $errs = ($errs | append "pq_kex_enabled!=true") }
    }

    let mr = (http-call "GET" $"($ep)/v1/multiraft/status")
    let mrj = (try-parse-json $mr.body)
    if $mr.status != 200 or $mrj == null {
        $errs = ($errs | append $"multiraft http=($mr.status)")
    } else if (($mrj.group_count? | default 0) < 1) {
        $errs = ($errs | append $"multiraft group_count=($mrj.group_count? | default 0)")
    }

    if ($errs | is-empty) {
        { passed: true, detail: $"health=ok pqc_kex=strict multiraft_groups=($mrj.group_count? | default 0)" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def release-claim-best-effort [ep: string, socket: string, claim_id: string, holder: string, known_fence: int]: nothing -> record {
    mut fence = $known_fence
    let cur = (http-call "GET" $"($ep)/v1/claims")
    let curj = (try-parse-json $cur.body)
    if $cur.status == 200 and $curj != null {
        let matched = (($curj.claims? | default []) | where {|c| ($c.id? | default "") == $claim_id })
        if ($matched | is-not-empty) {
            $fence = ($matched | first | get -o fence | default $fence)
        }
    }
    let rel_body = ({ claim_id: $claim_id, fence: $fence, holder: $holder } | to json -r)
    http-call "POST" "http://localhost/v1/claims/release" --socket $socket --body $rel_body
}

def check-f2 [ep: string, socket: string]: nothing -> record {
    let ts = (date now | format date "%s%9f")
    let session_id = $"self-host-verify-($ts)"
    let probe_host = $"self-host-probe-host-($ts)"
    let probe_unit = $"docs/self-host-probe-($ts)"
    let probe_extra_unit = $"docs/self-host-probe-extra-($ts)"
    let probe_secret_unit = $"docs/self-host-secret-probe-($ts)"
    let rival_session = $"($session_id)-rival"
    let secret_session = $"($session_id)-secret"
    mut errs = []
    mut claim_id = ""
    mut fence = 0
    mut rival_claim_id = ""
    mut rival_fence = 0
    mut secret_claim_id = ""
    mut secret_fence = 0

    let lifecycle_exc = (try {
        # 1. Acquire probe claim
        let acq_req = ({
            holder: { session_id: $session_id, host: $probe_host }
            scopes: [
                { target: "OnixResearch/kiln2", unit: $probe_unit }
                { target: $probe_host, unit: "kiln2.service" }
            ]
            lease_secs: 180
            purpose: "self-host verification live probe claim"
        } | to json -r)
        let acq = (http-call "POST" "http://localhost/v1/claims/acquire" --socket $socket --body $acq_req)
        let acqj = (try-parse-json $acq.body)
        if $acq.status != 200 or $acqj == null {
            $errs = ($errs | append $"acquire http=($acq.status) body=($acq.body | str substring 0..160)")
        } else {
            $claim_id = ($acqj.lease?.id? | default "")
            $fence = ($acqj.lease?.fence? | default 0)
            if ($claim_id | is-empty) {
                $errs = ($errs | append "acquire missing lease.id")
            }
        }

        if ($claim_id | is-not-empty) {
            # 2a-2c. Commuting claim mutations (touch, renew, widen) in parallel to leverage
            #        server-side Raft write batching & Wave 50 pipelining before narrow.
            let cid_snap = $claim_id
            let mut_results = ([
                { kind: "touch", url: "http://localhost/v1/claims/touch", body: ({ claim_id: $cid_snap, paths: [$"($probe_unit)/probe.md"] } | to json -r) }
                { kind: "renew", url: "http://localhost/v1/claims/renew", body: ({ claim_id: $cid_snap, extra_secs: 120 } | to json -r) }
                { kind: "widen", url: "http://localhost/v1/claims/widen", body: ({ claim_id: $cid_snap, scopes: [{ target: "OnixResearch/kiln2", unit: $probe_extra_unit }] } | to json -r) }
            ] | par-each --threads 3 --keep-order {|m|
                { kind: $m.kind, resp: (http-call "POST" $m.url --socket $socket --body $m.body) }
            })
            for mr in $mut_results {
                if $mr.resp.status != 200 {
                    $errs = ($errs | append $"($mr.kind) http=($mr.resp.status)")
                } else {
                    let mj = (try-parse-json $mr.resp.body)
                    let mf = ($mj.lease?.fence? | default 0)
                    if $mf > $fence {
                        $fence = $mf
                    }
                }
            }

            # 2d. Narrow (must run after widen; retains kiln2.service for step 4 conflict check)
            let narrow_req = ({
                claim_id: $claim_id
                scopes: [
                    { target: "OnixResearch/kiln2", unit: $probe_unit }
                    { target: $probe_host, unit: "kiln2.service" }
                ]
            } | to json -r)
            let narrow = (http-call "POST" "http://localhost/v1/claims/narrow" --socket $socket --body $narrow_req)
            if $narrow.status != 200 {
                $errs = ($errs | append $"narrow http=($narrow.status)")
            } else {
                let nj = (try-parse-json $narrow.body)
                $fence = ($nj.lease?.fence? | default $fence)
            }

            # 3-5. Independent negative-deny probes in parallel:
            #      stale fence release -> 409, rival system overlap -> 409, secret-screen purpose -> 400
            let stale_fence = if $fence > 0 { $fence - 1 } else { 0 }
            let probe_secret = $"("ghp")_("123456789012345678901234567890123456")"
            let neg_results = ([
                { kind: "stale", url: "http://localhost/v1/claims/release", body: ({ claim_id: $cid_snap, fence: $stale_fence, holder: $session_id } | to json -r) }
                { kind: "rival", url: "http://localhost/v1/claims/acquire", body: ({ holder: { session_id: $rival_session, host: $probe_host }, scopes: [{ target: $probe_host, unit: "system" }], lease_secs: 120, purpose: "negative deny rival system overlap probe" } | to json -r) }
                { kind: "secret", url: "http://localhost/v1/claims/acquire", body: ({ holder: { session_id: $secret_session, host: $probe_host }, scopes: [{ target: "OnixResearch/kiln2", unit: $probe_secret_unit }], lease_secs: 120, purpose: $"secret screen negative probe ($probe_secret)" } | to json -r) }
            ] | par-each --threads 3 --keep-order {|p|
                { kind: $p.kind, resp: (http-call "POST" $p.url --socket $socket --body $p.body) }
            })
            for nr in $neg_results {
                if $nr.kind == "stale" {
                    if $nr.resp.status != 409 {
                        $errs = ($errs | append $"stale_fence expected 409 got ($nr.resp.status)")
                    }
                } else if $nr.kind == "rival" {
                    if $nr.resp.status != 409 {
                        $errs = ($errs | append $"rival_system expected 409 got ($nr.resp.status)")
                        let rj = (try-parse-json $nr.resp.body)
                        $rival_claim_id = ($rj.lease?.id? | default "")
                        $rival_fence = ($rj.lease?.fence? | default 0)
                    }
                } else if $nr.kind == "secret" {
                    if $nr.resp.status != 400 {
                        $errs = ($errs | append $"secret_screen expected 400 got ($nr.resp.status)")
                        let sj = (try-parse-json $nr.resp.body)
                        $secret_claim_id = ($sj.lease?.id? | default "")
                        $secret_fence = ($sj.lease?.fence? | default 0)
                    }
                }
            }
        }
        ""
    } catch {|e|
        $"lifecycle exception: ($e.msg? | default ($e | to text))"
    })
    if ($lifecycle_exc | is-not-empty) {
        $errs = ($errs | append $lifecycle_exc)
    }

    # 6. Unconditional cleanup of all probe claims
    if ($rival_claim_id | is-not-empty) {
        let _ = (release-claim-best-effort $ep $socket $rival_claim_id $rival_session $rival_fence)
    }
    if ($secret_claim_id | is-not-empty) {
        let _ = (release-claim-best-effort $ep $socket $secret_claim_id $secret_session $secret_fence)
    }
    if ($claim_id | is-not-empty) {
        let rel = (release-claim-best-effort $ep $socket $claim_id $session_id $fence)
        if $rel.status != 200 {
            $errs = ($errs | append $"cleanup release http=($rel.status)")
        }
    }

    # Verify zero leaked probe claims
    let probe_claim_id = $claim_id
    let after = (http-call "GET" $"($ep)/v1/claims")
    let afterj = (try-parse-json $after.body)
    if $after.status != 200 or $afterj == null {
        $errs = ($errs | append $"post-cleanup claims check http=($after.status)")
    } else {
        let leaked = (($afterj.claims? | default []) | where {|c|
            let sid = ($c.holder?.session_id? | default "")
            let cid = ($c.id? | default "")
            ($cid == $probe_claim_id and ($probe_claim_id | is-not-empty)) or ($sid | str starts-with $session_id)
        })
        if ($leaked | length) > 0 {
            $errs = ($errs | append $"leaked_probe_claims=($leaked | length)")
        }
    }

    if ($errs | is-empty) {
        { passed: true, detail: $"acquire/touch/renew/widen/narrow/release ok; 409 stale+overlap & 400 secret-screen verified; leaked=0" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f3 [ep: string, socket: string]: nothing -> record {
    let payload = "kiln2-self-host-verify-cas-probe-payload-v1"
    let expected_hex = (blake3-hex $payload)
    let tasks = [
        "state_preserves"
        "prolly_diff"
        "claims_preserves"
        "fabric_assertions"
        "cas_roots"
        "cas_roundtrip"
        "cas_bad_hash"
    ]
    let errs = ($tasks | par-each --threads 7 --keep-order {|task|
        mut task_errs = []
        if $task == "state_preserves" {
            let sp = (http-call "GET" $"($ep)/v1/state/preserves" --binary)
            if $sp.status != 200 {
                $task_errs = ($task_errs | append $"state/preserves http=($sp.status)")
            } else {
                let ct = ($sp.headers | get -o "content-type" | default "")
                let root = ($sp.headers | get -o "x-kiln2-prolly-root" | default "")
                if not ($ct | str contains "application/vnd.preserves.packed") {
                    $task_errs = ($task_errs | append $"state/preserves content-type=($ct)")
                }
                if ($root | is-empty) {
                    $task_errs = ($task_errs | append "state/preserves missing X-Kiln2-Prolly-Root")
                }
            }
        } else if $task == "prolly_diff" {
            let pd = (http-call "GET" $"($ep)/v1/prolly/diff")
            let pdj = (try-parse-json $pd.body)
            if $pd.status != 200 or $pdj == null {
                $task_errs = ($task_errs | append $"prolly/diff http=($pd.status)")
            } else {
                let pr = ($pdj.prolly_root? | default "")
                let bc = ($pdj.block_count? | default 0)
                if ($pr | is-empty) { $task_errs = ($task_errs | append "prolly/diff missing prolly_root") }
                if $bc < 1 { $task_errs = ($task_errs | append $"prolly/diff block_count=($bc)") }
            }
        } else if $task == "claims_preserves" {
            let cp = (http-call "GET" $"($ep)/v1/claims?format=preserves" --binary)
            if $cp.status != 200 {
                $task_errs = ($task_errs | append $"claims?format=preserves http=($cp.status)")
            }
        } else if $task == "fabric_assertions" {
            let fa = (http-call "GET" $"($ep)/v1/fabric/assertions" --binary)
            if $fa.status != 200 {
                $task_errs = ($task_errs | append $"fabric/assertions http=($fa.status)")
            }
        } else if $task == "cas_roots" {
            let cr = (http-call "GET" $"($ep)/v1/cas/roots")
            if $cr.status != 200 {
                $task_errs = ($task_errs | append $"cas/roots http=($cr.status)")
            }
        } else if $task == "cas_roundtrip" {
            let put = (http-call "POST" "http://localhost/v1/cas/put" --socket $socket --body $payload --content-type "application/octet-stream")
            let putj = (try-parse-json $put.body)
            if $put.status != 200 or $putj == null {
                $task_errs = ($task_errs | append $"cas/put http=($put.status)")
            } else {
                let got_hex = ($putj.hex? | default "")
                if $got_hex != $expected_hex {
                    $task_errs = ($task_errs | append $"cas/put hex mismatch got=($got_hex) want=($expected_hex)")
                } else {
                    let blk = (http-call "GET" $"($ep)/v1/cas/block/($got_hex)" --binary)
                    if $blk.status != 200 {
                        $task_errs = ($task_errs | append $"cas/block http=($blk.status)")
                    } else if ($blk.body | into binary) != ($payload | encode utf-8) {
                        $task_errs = ($task_errs | append "cas/block payload byte mismatch")
                    }
                }
            }
        } else if $task == "cas_bad_hash" {
            let bad = (http-call "GET" $"($ep)/v1/cas/block/not-a-hash")
            if $bad.status != 400 {
                $task_errs = ($task_errs | append $"cas/block/not-a-hash expected 400 got ($bad.status)")
            }
        }
        $task_errs
    } | flatten)

    if ($errs | is-empty) {
        { passed: true, detail: $"preserves+prolly+cas roundtrip ok hex=($expected_hex | str substring 0..16) bad_hash=400" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f4 [ep: string, since_turn: int]: nothing -> record {
    mut errs = []

    let gate = (^nu scripts/kiln2_flight_replay_gate.nu verify --endpoint $ep --since-turn $since_turn --dst-passed --json | complete)
    let gatej = (try-parse-json $gate.stdout)
    if $gate.exit_code != 0 or $gatej == null {
        return { passed: false, detail: $"flight_replay_gate exit=($gate.exit_code) err=($gate.stderr | str trim)" }
    }

    let rv = ($gatej.replay_verified? | default false)
    let tv = ($gatej.turns_verified? | default 0)
    if not $rv { $errs = ($errs | append "replay_verified!=true") }
    if $tv <= 0 { $errs = ($errs | append $"turns_verified=($tv)") }

    let oracle = ($gatej.differential_oracle_receipt? | default null)
    if $oracle == null {
        $errs = ($errs | append "missing differential_oracle_receipt")
    } else {
        let trusted_gen = ($gatej.export_final_state_digest? | default (blake3-text "kiln2-self-host-trusted-gen"))
        let cand_raw = ($gatej.capsule_digest? | default (blake3-text "kiln2-self-host-candidate-gen"))
        let candidate_gen = if $cand_raw == $trusted_gen {
            blake3-text $"($trusted_gen)-candidate"
        } else {
            $cand_raw
        }

        let oc = (^kiln2 ouroboros-check
            --channel ouroboros/self-host-verify
            --trusted-gen $trusted_gen
            --candidate-gen $candidate_gen
            --changed crates/kiln-projections/src/lib.rs
            --differential-parity-passed
            --rising-tide-promoted
            --oracle-receipt ($oracle | to json -r)
            | complete)
        let ocj = (try-parse-json $oc.stdout)
        if $oc.exit_code != 0 or $ocj == null {
            $errs = ($errs | append $"ouroboros-check exit=($oc.exit_code) err=($oc.stderr | str trim)")
        } else if ($ocj.decision?.status? | default "") != "autonomous_merge_admitted" {
            $errs = ($errs | append $"ouroboros decision=($ocj.decision?.status? | default 'missing')")
        }

        let tampered = ($oracle | upsert ops_verified (($oracle.ops_verified? | default 4200) + 1))
        let oc_bad = (^kiln2 ouroboros-check
            --channel ouroboros/self-host-verify
            --trusted-gen $trusted_gen
            --candidate-gen $candidate_gen
            --changed crates/kiln-projections/src/lib.rs
            --differential-parity-passed
            --rising-tide-promoted
            --oracle-receipt ($tampered | to json -r)
            | complete)
        if $oc_bad.exit_code == 0 {
            $errs = ($errs | append "tampered oracle receipt unexpectedly succeeded (exit=0)")
        }
    }

    if ($errs | is-empty) {
        { passed: true, detail: $"turns_verified=($tv) ouroboros=autonomous_merge_admitted tamper_denied=true" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f5 [ep: string, socket: string]: nothing -> record {
    let valid_gate = (blake3-text "self-host-verify-gate-digest")
    let valid_bundle = (blake3-text "self-host-verify-cas-bundle")
    let valid_head = (blake3-text "self-host-verify-head-digest")
    let placeholder_head = $"b3:('1' | fill -a left -c '1' -w 64)"
    let ts = (date now | format date "%s%9f")

    let tasks = [
        "changes_and_collision"
        "merge_verdicts"
        "placeholder_deny"
        "cli_list"
    ]
    let results = ($tasks | par-each --threads 4 --keep-order {|task|
        mut task_errs = []
        mut changes_count = 0
        mut collision_checked = false
        if $task == "changes_and_collision" {
            let ch = (http-call "GET" $"($ep)/v1/changes")
            let chj = (try-parse-json $ch.body)
            if $ch.status != 200 or $chj == null {
                $task_errs = ($task_errs | append $"GET /v1/changes http=($ch.status)")
            } else {
                let existing = ($chj.changes? | default [])
                $changes_count = ($existing | length)
                if ($existing | is-not-empty) {
                    let first_id = ($existing | first | get -o change_id | default "")
                    if ($first_id | is-not-empty) {
                        $collision_checked = true
                        let collision_req = ({
                            change_id: $first_id
                            repo: "OnixResearch/self-host-collision-probe"
                            tier: "core-infra"
                            base_branch: "main"
                            head_sha: "0123456789abcdef0123456789abcdef01234567"
                            head_digest: $valid_head
                            route_kind: "auto_merge_ready"
                            gate_digest: $valid_gate
                            cas_bundle_hash: $valid_bundle
                            changed_files: ["docs/self-host-probe.md"]
                            status: "open"
                            updated_at_ms: 0
                        } | to json -r)
                        let c_resp = (http-call "POST" "http://localhost/v1/changes" --socket $socket --body $collision_req)
                        if $c_resp.status != 409 {
                            $task_errs = ($task_errs | append $"change_id collision expected 409 got ($c_resp.status)")
                        }
                    }
                }
            }
        } else if $task == "merge_verdicts" {
            let mv = (http-call "GET" $"($ep)/v1/merge-verdicts")
            if $mv.status != 200 {
                $task_errs = ($task_errs | append $"GET /v1/merge-verdicts http=($mv.status)")
            }
        } else if $task == "placeholder_deny" {
            let bad_placeholder = ({
                change_id: $"self-host-placeholder-probe-($ts)"
                repo: "OnixResearch/kiln2"
                tier: "core-infra"
                base_branch: "main"
                head_sha: "0123456789abcdef0123456789abcdef01234567"
                head_digest: $placeholder_head
                route_kind: "auto_merge_ready"
                gate_digest: $valid_gate
                cas_bundle_hash: $valid_bundle
                changed_files: ["docs/self-host-probe.md"]
                status: "open"
                updated_at_ms: 0
            } | to json -r)
            let p_resp = (http-call "POST" "http://localhost/v1/changes" --socket $socket --body $bad_placeholder)
            if $p_resp.status != 400 {
                $task_errs = ($task_errs | append $"placeholder head_digest expected 400 got ($p_resp.status)")
            }
        } else if $task == "cli_list" {
            let cli = (^nu scripts/kiln2_cockpit_changes.nu list --json | complete)
            if $cli.exit_code != 0 {
                $task_errs = ($task_errs | append $"kiln2_cockpit_changes list exit=($cli.exit_code)")
            }
        }
        { task: $task, errs: $task_errs, changes_count: $changes_count, collision_checked: $collision_checked }
    })

    let by_task = ($results | reduce -f {} {|it, acc| $acc | upsert $it.task $it })
    let errs = ($results | each {|r| $r.errs } | flatten)

    if ($errs | is-empty) {
        { passed: true, detail: $"changes=($by_task.changes_and_collision.changes_count) placeholder=400 collision_409=($by_task.changes_and_collision.collision_checked) cli_list=ok" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f6 [ep: string]: nothing -> record {
    mut errs = []

    let web = (^nu scripts/cockpit_web_verify.nu verify --json | complete)
    let webj = (try-parse-json $web.stdout)
    if $web.exit_code != 0 or $webj == null or ($webj.ok? | default false) != true {
        $errs = ($errs | append $"cockpit_web_verify exit=($web.exit_code) ok=($webj.ok? | default false)")
    }

    let cc = (http-call "GET" $"($ep)/v1/cockpit/contract")
    if $cc.status != 200 { $errs = ($errs | append $"cockpit/contract http=($cc.status)") }

    let cf = (http-call "GET" $"($ep)/v1/cockpit/factory")
    if $cf.status != 200 { $errs = ($errs | append $"cockpit/factory http=($cf.status)") }

    let steer = (http-call "POST" $"($ep)/v1/cockpit/steer" --body "{}")
    if not ($steer.status in [400 401 403]) {
        $errs = ($errs | append $"cockpit/steer unauth expected 400/401/403 got ($steer.status)")
    }

    if ($errs | is-empty) {
        { passed: true, detail: $"cockpit_web=ok contract=200 factory=200 steer_unauth=($steer.status)" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f7 [ep: string]: nothing -> record {
    mut errs = []

    let lin = (http-call "GET" $"($ep)/v1/lineage/verify")
    let linj = (try-parse-json $lin.body)
    if $lin.status != 200 or $linj == null or ($linj.actor_wasm?.zero_wasi_verified? | default false) != true {
        $errs = ($errs | append $"lineage/verify http=($lin.status) zero_wasi=($linj.actor_wasm?.zero_wasi_verified? | default false)")
    }

    let vlt = (http-call "GET" $"($ep)/v1/vault/status")
    let vltj = (try-parse-json $vlt.body)
    if $vlt.status != 200 or $vltj == null or ($vltj.ok? | default false) != true or ($vltj.vault_secrets_backed? | default false) != true {
        $errs = ($errs | append $"vault/status http=($vlt.status) ok=($vltj.ok? | default false)")
    }

    let fab = (http-call "GET" $"($ep)/v1/fabric/descriptor")
    let fabj = (try-parse-json $fab.body)
    if $fab.status != 200 or $fabj == null or ($fabj.wasi_forbidden? | default false) != true {
        $errs = ($errs | append $"fabric/descriptor http=($fab.status) wasi_forbidden=($fabj.wasi_forbidden? | default false)")
    }

    let cmp = (http-call "GET" $"($ep)/v1/compute/offers")
    let cmpj = (try-parse-json $cmp.body)
    if $cmp.status != 200 or $cmpj == null or ($cmpj.compute_engine? | default "") != "molten-core::compute_capacity" {
        $errs = ($errs | append $"compute/offers http=($cmp.status) engine=($cmpj.compute_engine? | default '')")
    }

    if ($errs | is-empty) {
        { passed: true, detail: "zero_wasi=true vault_backed=true wasi_forbidden=true compute=molten-core::compute_capacity" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f8 [ep: string]: nothing -> record {
    mut errs = []

    let wf = (http-call "GET" $"($ep)/v1/workflows")
    let wfj = (try-parse-json $wf.body)
    if $wf.status != 200 or $wfj == null or (($wfj.compiled_workflow_count? | default 0) < 1) {
        $errs = ($errs | append $"workflows http=($wf.status) count=($wfj.compiled_workflow_count? | default 0)")
    }

    let b1 = (^kiln2 cairn-budget --tasks 4 --crates 2 --est-secs 120 | complete)
    let b1j = (try-parse-json $b1.stdout)
    if $b1.exit_code != 0 or ($b1j.single_worker_ready? | default false) != true {
        $errs = ($errs | append $"cairn-budget small exit=($b1.exit_code) ready=($b1j.single_worker_ready? | default false)")
    }

    let b2 = (^kiln2 cairn-budget --tasks 18 --crates 9 --est-secs 600 | complete)
    let b2j = (try-parse-json $b2.stdout)
    if $b2.exit_code != 0 or ($b2j.single_worker_ready? | default true) != false {
        $errs = ($errs | append $"cairn-budget large exit=($b2.exit_code) ready=($b2j.single_worker_ready? | default true)")
    }

    let ts = (^kiln2 triad-status | complete)
    let tsj = (try-parse-json $ts.stdout)
    if $ts.exit_code != 0 or ($tsj.rising_tide_mandate_enforced? | default false) != true {
        $errs = ($errs | append $"triad-status exit=($ts.exit_code) rising_tide=($tsj.rising_tide_mandate_enforced? | default false)")
    }

    let ncl_files = (glob "workflows/*.ncl" | where {|f| not (($f | path basename) | str contains "prelude") } | sort)
    if ($ncl_files | length) != 10 {
        $errs = ($errs | append $"expected 10 non-prelude workflows, found ($ncl_files | length)")
    }
    let lint_results = ($ncl_files | par-each --threads 4 --keep-order {|f|
        let l = (^lattice lint --strict $f | complete)
        { file: ($f | path basename), ok: ($l.exit_code == 0) }
    })
    let lint_ok = ($lint_results | where ok | length)
    for lr in ($lint_results | where {|r| not $r.ok }) {
        $errs = ($errs | append $"lattice lint failed: ($lr.file)")
    }

    if ($errs | is-empty) {
        { passed: true, detail: $"compiled_workflows=($wfj.compiled_workflow_count? | default 0) cairn_budget=ok triad=ok lattice_lint=($lint_ok)/($ncl_files | length)" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f9 [ep: string, socket: string]: nothing -> record {
    let reqs = [
        ({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} } | to json -r)
        ({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} } | to json -r)
        ({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "kiln2_status", arguments: {} } } | to json -r)
        ({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "kiln2_claims", arguments: {} } } | to json -r)
        ({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "kiln2_projects", arguments: {} } } | to json -r)
        ({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "kiln2_status", arguments: {} }, progressToken: 42 } | to json -r)
        ({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "kiln2_claims", arguments: {}, progressToken: 42 } } | to json -r)
    ]
    let stdin_payload = (($reqs | str join "\n") + "\n")

    let out = (with-env { KILN2_ENDPOINT: $ep, KILN2_UDS_SOCKET: $socket } {
        $stdin_payload | ^kiln2 mcp-serve --dev-domain | complete
    })
    if $out.exit_code != 0 {
        return { passed: false, detail: $"mcp-serve exit=($out.exit_code) err=($out.stderr | str trim)" }
    }

    let lines = ($out.stdout | lines | where {|l| ($l | str trim | is-not-empty) })
    mut errs = []
    if ($lines | length) != 7 {
        $errs = ($errs | append $"expected 7 jsonrpc responses got ($lines | length)")
    }
    mut ok_ids = []
    for line in $lines {
        let resp = (try-parse-json $line)
        if $resp == null {
            $errs = ($errs | append "non-json mcp response line")
        } else {
            let rid = ($resp.id? | default (-1))
            let has_err = (($resp | get -o error) != null)
            let has_res = (($resp | get -o result) != null)
            if $has_err or (not $has_res) {
                $errs = ($errs | append $"id=($rid) err=($resp.error? | default 'missing result')")
            } else {
                $ok_ids = ($ok_ids | append $rid)
            }
        }
    }

    if ($errs | is-empty) {
        { passed: true, detail: "mcp-serve 7/7 jsonrpc ok including outer+params progressToken=42" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f10 [ep: string]: nothing -> record {
    let tasks = [
        "otel_http"
        "host_preflight_self_test"
        "host_preflight_check"
        "rust_cache_audit"
        "perf_hillclimb"
        "fleet_drift_sentinel"
    ]
    let results = ($tasks | par-each --threads 6 --keep-order {|task|
        mut task_errs = []
        mut bottleneck_suffix = ""
        if $task == "otel_http" {
            let th = (http-call "GET" $"($ep)/v1/health" --headers [$"traceparent: ($TRACEPARENT_PROBE)"])
            let echoed = ($th.headers | get -o "traceparent" | default "")
            if $th.status != 200 or (not ($echoed | str contains $TRACE_ID_PROBE)) {
                $task_errs = ($task_errs | append $"traceparent echo mismatch got='($echoed)'")
            }

            let sp = (http-call "GET" $"($ep)/v1/otel/spans")
            let spj = (try-parse-json $sp.body)
            if $sp.status != 200 or $spj == null {
                $task_errs = ($task_errs | append $"otel/spans http=($sp.status)")
            } else {
                let matched = (($spj.spans? | default []) | where {|s| ($s.trace_id? | default "") == $TRACE_ID_PROBE })
                if ($matched | is-empty) {
                    $task_errs = ($task_errs | append $"trace_id ($TRACE_ID_PROBE) not found in /v1/otel/spans")
                }
            }

            let post_sp = (http-call "POST" $"($ep)/v1/otel/spans")
            if $post_sp.status != 405 {
                $task_errs = ($task_errs | append $"POST /v1/otel/spans expected 405 got ($post_sp.status)")
            }

            let met = (http-call "GET" $"($ep)/v1/metrics")
            let metj = (try-parse-json $met.body)
            if $met.status != 200 or ($metj.telemetry?.schema? | default "") != "kiln2.telemetry.v1" {
                $task_errs = ($task_errs | append $"metrics telemetry.schema=($metj.telemetry?.schema? | default '')")
            } else {
                mut metrics_parts = []
                let rc_bps = ($metj | get -o read_cache_hit_bps)
                if $rc_bps != null {
                    $metrics_parts = ($metrics_parts | append $"read_cache_hit_bps=($rc_bps | into int)")
                }
                let bs = ($metj.telemetry?.bottleneck_summary? | default null)
                let top_stage = if $bs != null { $bs.top_stage? | default "" | into string } else { "" }
                if ($top_stage | is-not-empty) {
                    let top_p95 = ($bs.top_p95_us? | default 0 | into int)
                    $metrics_parts = ($metrics_parts | append $"top_bottleneck=($top_stage)\(($top_p95)us\)")
                }
                let hp_max = ($metj.telemetry?.stages?.http_parse?.max_us? | default ($metj.http_parse?.max_us? | default null))
                if $hp_max != null {
                    $metrics_parts = ($metrics_parts | append $"http_parse_max_us=($hp_max | into int)")
                }
                if ($metrics_parts | is-not-empty) {
                    $bottleneck_suffix = $" ($metrics_parts | str join ' ')"
                }
            }
        } else if $task == "host_preflight_self_test" {
            let pf_self = (^nu scripts/kiln2_host_preflight.nu self-test --json | complete)
            let pf_self_j = (try-parse-json $pf_self.stdout)
            if $pf_self.exit_code != 0 or ($pf_self_j.ok? | default false) != true {
                $task_errs = ($task_errs | append $"host_preflight self-test exit=($pf_self.exit_code)")
            }
        } else if $task == "host_preflight_check" {
            let pf_chk = (^nu scripts/kiln2_host_preflight.nu check --json | complete)
            let pf_chk_j = (try-parse-json $pf_chk.stdout)
            if $pf_chk.exit_code != 0 or ($pf_chk_j.ok? | default false) != true or (($pf_chk_j.blocker_count? | default 1) != 0) {
                $task_errs = ($task_errs | append $"host_preflight check exit=($pf_chk.exit_code) blockers=($pf_chk_j.blocker_count? | default (-1))")
            }
        } else if $task == "rust_cache_audit" {
            let rc = (^nu scripts/kiln2_rust_cache_audit.nu status --json | complete)
            let rcj = (try-parse-json $rc.stdout)
            let rc_non_remote_blockers = if $rcj != null {
                ($rcj.blockers? | default []) | where {|b| ($b.code? | default "") != "host_unreachable" } | length
            } else {
                1
            }
            let rc_local_ok = if $rcj != null {
                let local_hosts = (($rcj.hosts? | default []) | where {|h| ($h.transport? | default "") == "local" })
                ($local_hosts | is-not-empty) and (($local_hosts | first | get -o blockers | default [] | length) == 0)
            } else {
                false
            }
            if $rc.exit_code != 0 or (not $rc_local_ok) or $rc_non_remote_blockers != 0 {
                $task_errs = ($task_errs | append $"rust_cache_audit exit=($rc.exit_code) local_ok=($rc_local_ok) blockers=($rc_non_remote_blockers)")
            }
        } else if $task == "perf_hillclimb" {
            let hc = (^nu scripts/kiln2_perf_hillclimb.nu audit --json | complete)
            if $hc.exit_code != 0 {
                $task_errs = ($task_errs | append $"perf_hillclimb exit=($hc.exit_code)")
            }
        } else if $task == "fleet_drift_sentinel" {
            let dr = (^nu scripts/fleet_drift_sentinel.nu scan --json | complete)
            let drj = (try-parse-json $dr.stdout)
            if $dr.exit_code != 0 or $drj == null or ($drj.mantle_provenance?.all_verified? | default false) != true {
                $task_errs = ($task_errs | append $"fleet_drift_sentinel exit=($dr.exit_code) all_verified=($drj.mantle_provenance?.all_verified? | default false)")
            }
        }
        { errs: $task_errs, bottleneck_suffix: $bottleneck_suffix }
    })

    let errs = ($results | each {|r| $r.errs } | flatten)
    let bottleneck_suffix = ($results | each {|r| $r.bottleneck_suffix } | where {|s| $s | is-not-empty } | get -o 0 | default "")

    if ($errs | is-empty) {
        { passed: true, detail: $"otel traceparent+405+metrics ok; preflight/cache/hillclimb/drift ok($bottleneck_suffix)" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f11 [ep: string]: nothing -> record {
    let tasks = [
        "projects"
        "cairn_splitter"
        "worker_pool"
        "auto_plan"
    ]
    let errs = ($tasks | par-each --threads 4 --keep-order {|task|
        mut task_errs = []
        if $task == "projects" {
            let pr = (http-call "GET" $"($ep)/v1/projects")
            let prj = (try-parse-json $pr.body)
            if $pr.status != 200 or $prj == null {
                $task_errs = ($task_errs | append $"projects http=($pr.status)")
            } else {
                let k2 = (($prj.projects? | default []) | where {|p| ($p.repo? | default "") == "OnixResearch/kiln2" })
                if ($k2 | is-empty) {
                    $task_errs = ($task_errs | append "OnixResearch/kiln2 not in /v1/projects")
                } else {
                    let p = ($k2 | first)
                    if ($p.cairn_enabled? | default false) != true { $task_errs = ($task_errs | append "cairn_enabled!=true") }
                    if ($p.mantle_native? | default false) != true { $task_errs = ($task_errs | append "mantle_native!=true") }
                    if ($p.vein_octet_enabled? | default false) != true { $task_errs = ($task_errs | append "vein_octet_enabled!=true") }
                }
            }
        } else if $task == "cairn_splitter" {
            let sp = (^nu scripts/kiln2_cairn_splitter.nu scan --limit 1 --json | complete)
            let spj = (try-parse-json $sp.stdout)
            if $sp.exit_code != 0 or ($spj.classifier? | default "") != "kiln2_cli" or (($spj.scanned_cairns? | default 0) <= 0) {
                $task_errs = ($task_errs | append $"cairn_splitter exit=($sp.exit_code) classifier=($spj.classifier? | default '') scanned=($spj.scanned_cairns? | default 0)")
            }
        } else if $task == "worker_pool" {
            let wp = (^nu scripts/kiln2_worker_pool.nu plan --max-slots 2 --include-tcb --json | complete)
            let wpj = (try-parse-json $wp.stdout)
            if $wp.exit_code != 0 or ($wpj.ok? | default false) != true {
                $task_errs = ($task_errs | append $"worker_pool plan exit=($wp.exit_code) ok=($wpj.ok? | default false)")
            }
        } else if $task == "auto_plan" {
            let ap = (^nu scripts/kiln2_auto_plan.nu plan . --json | complete)
            let apj = (try-parse-json $ap.stdout)
            if $ap.exit_code != 0 or (($apj.nix_invocations? | default (-1)) != 0) {
                $task_errs = ($task_errs | append $"auto_plan exit=($ap.exit_code) nix_invocations=($apj.nix_invocations? | default (-1))")
            }
        }
        $task_errs
    } | flatten)

    if ($errs | is-empty) {
        { passed: true, detail: "kiln2 enrolled (cairn+mantle+vein_octet); splitter/pool/auto_plan ok" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def check-f12 [skip_slow: bool]: nothing -> record {
    if $skip_slow {
        return { passed: true, detail: "skipped (--skip-slow-workflows)" }
    }
    let tasks = [
        "select_worker"
        "live_gate_cairn_build"
        "live_gate_ouroboros"
        "cas_envelope"
        "cairn_validate"
    ]
    let results = ($tasks | par-each --threads 6 --keep-order {|task|
        mut task_errs = []
        mut select_status = ""
        if $task == "select_worker" {
            let s1 = (^nu scripts/cairn_self_build.nu select-worker | complete)
            let s1j = (try-parse-json $s1.stdout)
            let s1_reasons = ($s1j.requested_placement?.denial_reasons? | default [])
            let s1_mem_backpressure = (
                ($s1.exit_code != 0)
                and ($s1j != null)
                and (($s1j.schema? | default "") == "kiln2.aspen-compute-live-offers.v1")
                and ($s1j.all_hosts_fresh? | default false)
                and (($s1j.host_count? | default 0) >= 1)
                and ($s1_reasons | any {|r| ($r | into string | str contains "INSUFFICIENT_MEMORY_DENIED") })
            )
            $select_status = if $s1.exit_code == 0 {
                "admitted"
            } else if $s1_mem_backpressure {
                "backpressure_ram_guard"
            } else {
                $task_errs = ($task_errs | append $"select-worker exit=($s1.exit_code)")
                "failed"
            }
        } else if $task == "live_gate_cairn_build" {
            let s2 = (^nu scripts/cairn_self_build.nu live-gate cairn-build-gate | complete)
            if $s2.exit_code != 0 { $task_errs = ($task_errs | append $"live-gate cairn-build-gate exit=($s2.exit_code)") }
        } else if $task == "live_gate_ouroboros" {
            let s3 = (^nu scripts/cairn_self_build.nu live-gate ouroboros-daemon | complete)
            if $s3.exit_code != 0 { $task_errs = ($task_errs | append $"live-gate ouroboros-daemon exit=($s3.exit_code)") }
        } else if $task == "cas_envelope" {
            let s4 = (^nu scripts/mantle_cas_bao.nu verify-cas-envelope | complete)
            if $s4.exit_code != 0 { $task_errs = ($task_errs | append $"verify-cas-envelope exit=($s4.exit_code)") }
        } else if $task == "cairn_validate" {
            let s5 = (^cairn validate --root . --strict | complete)
            if $s5.exit_code != 0 { $task_errs = ($task_errs | append $"cairn validate exit=($s5.exit_code)") }
        }
        { errs: $task_errs, select_status: $select_status }
    })

    let errs = ($results | each {|r| $r.errs } | flatten)
    let select_status = ($results | each {|r| $r.select_status } | where {|s| $s | is-not-empty } | get -o 0 | default "failed")

    if ($errs | is-empty) {
        { passed: true, detail: $"select-worker=($select_status) + live-gate[cairn-build-gate,ouroboros-daemon] + cas-envelope + cairn validate ok" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def discover-kiln2-store-dir []: nothing -> string {
    let from_current_gen = (try {
        let gen_link = "/var/lib/kiln2/current-gen"
        if ($gen_link | path exists) {
            let candidate = ($gen_link | path expand)
            if ($candidate | str starts-with "/mantle/store/") and ($"($candidate)/bin/kiln2" | path exists) {
                $candidate
            } else {
                ""
            }
        } else {
            ""
        }
    } catch {
        ""
    })
    if ($from_current_gen | is-not-empty) {
        return $from_current_gen
    }
    let from_which = (try {
        let bin_path = (which kiln2 | get 0.path | path expand)
        let candidate = ($bin_path | path dirname | path dirname)
        if ($candidate | str starts-with "/mantle/store/") and ($"($candidate)/bin/kiln2" | path exists) {
            $candidate
        } else {
            ""
        }
    } catch {
        ""
    })
    if ($from_which | is-not-empty) {
        return $from_which
    }
    let from_glob = (try {
        let dirs = (glob "/mantle/store/*-kiln2" | where {|p| ($"($p)/bin/kiln2" | path exists) } | sort)
        if ($dirs | is-not-empty) { $dirs | last } else { "" }
    } catch {
        ""
    })
    if ($from_glob | is-not-empty) {
        $from_glob
    } else {
        ""
    }
}

def check-f13 [ep: string, socket: string]: nothing -> record {
    let tasks = [
        "cas_roundtrip"
        "ca_toolchain_discover"
        "ca_toolchain_parity"
        "ca_release_seal"
        "ca_release_flip"
    ]
    let results = ($tasks | par-each --threads 6 --keep-order {|task|
        mut task_errs = []
        mut sharded_state = ""
        mut mantle_cas_state = ""
        mut sub_ok = false

        if $task == "cas_roundtrip" {
            # 1. Sharded CAS put/get roundtrip over UDS + Mantle CAS (:7780) write-through & read-through
            let cas_payload = "kiln2-self-host-verify-f13-ca-store-native-v1"
            let expected_hex = (blake3-hex $cas_payload)
            let expected_hash = $"b3:($expected_hex)"
            let expected_prefix = ($expected_hex | str substring 0..<2)
            let expected_sharded = $"objects/($expected_prefix)/($expected_hex)"
            let mantle_cas_url = "http://127.0.0.1:7780"
            $sharded_state = "pending_w47"
            $mantle_cas_state = "unavailable"

            let put = (http-call "POST" "http://localhost/v1/cas/put" --socket $socket --body $cas_payload --content-type "application/octet-stream")
            let putj = (try-parse-json $put.body)
            if $put.status != 200 or $putj == null {
                $task_errs = ($task_errs | append $"f13 cas/put http=($put.status)")
            } else {
                let got_hash = ($putj.hash? | default "")
                let got_hex = ($putj.hex? | default "")
                if $got_hash != $expected_hash {
                    $task_errs = ($task_errs | append $"f13 cas/put hash mismatch got=($got_hash) want=($expected_hash)")
                }
                if $got_hex != $expected_hex {
                    $task_errs = ($task_errs | append $"f13 cas/put hex mismatch got=($got_hex) want=($expected_hex)")
                }
                let got_sharded = ($putj | get -o sharded_rel_path)
                if $got_sharded != null {
                    if $got_sharded != $expected_sharded {
                        $task_errs = ($task_errs | append $"f13 cas/put sharded_rel_path mismatch got=($got_sharded) want=($expected_sharded)")
                        $sharded_state = "mismatch"
                    } else {
                        $sharded_state = "verified"
                    }
                }
                let blk = (http-call "GET" $"($ep)/v1/cas/block/($expected_hex)" --binary)
                if $blk.status != 200 {
                    $task_errs = ($task_errs | append $"f13 cas/block http=($blk.status)")
                } else if ($blk.body | into binary) != ($cas_payload | encode utf-8) {
                    $task_errs = ($task_errs | append "f13 cas/block payload byte mismatch")
                }

                # 1b. Mantle CAS HTTP (:7780) write-through & read-through verification when listening
                let got_mirrored = ($putj | get -o mantle_cas_mirrored)
                let wt = (http-call "GET" $"($mantle_cas_url)/v1/cas/objects/($expected_hex)" --binary)
                if $wt.exit_code == 0 and $wt.status > 0 {
                    mut mcas_ok = true
                    if $got_mirrored != null and $got_mirrored != true {
                        $task_errs = ($task_errs | append $"f13 cas/put mantle_cas_mirrored=($got_mirrored) while ($mantle_cas_url) reachable")
                        $mcas_ok = false
                    }
                    if $wt.status != 200 {
                        $task_errs = ($task_errs | append $"f13 mantle_cas write-through GET http=($wt.status)")
                        $mcas_ok = false
                    } else {
                        let wt_bytes = ($wt.body | into binary)
                        let wt_hex = (blake3-bin-hex $wt_bytes)
                        if $wt_bytes != ($cas_payload | encode utf-8) or $wt_hex != $expected_hex {
                            $task_errs = ($task_errs | append $"f13 mantle_cas write-through byte/blake3 mismatch got=($wt_hex) want=($expected_hex)")
                            $mcas_ok = false
                        }
                    }

                    let rt_ts = (date now | format date "%s%9f")
                    let rt_payload = $"kiln2-self-host-f13-readthrough-($rt_ts)"
                    let rt_hex = (blake3-hex $rt_payload)
                    let rt_put = (http-call "PUT" $"($mantle_cas_url)/v1/cas/objects/($rt_hex)" --body $rt_payload --content-type "application/octet-stream")
                    if $rt_put.status < 200 or $rt_put.status >= 300 {
                        $task_errs = ($task_errs | append $"f13 mantle_cas read-through PUT http=($rt_put.status)")
                        $mcas_ok = false
                    } else {
                        let rt_get = (http-call "GET" $"($ep)/v1/cas/block/($rt_hex)" --binary)
                        if $rt_get.status != 200 {
                            $task_errs = ($task_errs | append $"f13 mantle_cas read-through GET /v1/cas/block http=($rt_get.status)")
                            $mcas_ok = false
                        } else if ($rt_get.body | into binary) != ($rt_payload | encode utf-8) {
                            $task_errs = ($task_errs | append "f13 mantle_cas read-through byte mismatch")
                            $mcas_ok = false
                        }
                    }

                    $mantle_cas_state = if $mcas_ok { "verified" } else { "failed" }
                } else {
                    $mantle_cas_state = "unavailable"
                }
            }
            $sub_ok = ($task_errs | is-empty)
        } else if $task == "ca_toolchain_discover" {
            if not ("scripts/kiln2_ca_toolchain.nu" | path exists) {
                $task_errs = ($task_errs | append "missing scripts/kiln2_ca_toolchain.nu")
            } else {
                let disc = (^nu scripts/kiln2_ca_toolchain.nu discover --json | complete)
                let discj = (try-parse-json $disc.stdout)
                if $disc.exit_code != 0 or $discj == null {
                    $task_errs = ($task_errs | append $"ca_toolchain discover exit=($disc.exit_code)")
                } else {
                    if ($discj.schema? | default "") != "kiln2.ca-toolchain.v1" {
                        $task_errs = ($task_errs | append $"ca_toolchain discover schema=($discj.schema? | default '')")
                    }
                    if ($discj.nix_invocations? | default (-1)) != 0 {
                        $task_errs = ($task_errs | append $"ca_toolchain discover nix_invocations=($discj.nix_invocations? | default (-1))")
                    }
                }
                $sub_ok = ($disc.exit_code == 0 and $discj != null)
            }
        } else if $task == "ca_toolchain_parity" {
            if ("scripts/kiln2_ca_toolchain.nu" | path exists) {
                let par = (^nu scripts/kiln2_ca_toolchain.nu verify-parity --json | complete)
                let parj = (try-parse-json $par.stdout)
                if $par.exit_code != 0 or $parj == null {
                    $task_errs = ($task_errs | append $"ca_toolchain verify-parity exit=($par.exit_code)")
                } else if ($parj.nix_invocations? | default (-1)) != 0 {
                    $task_errs = ($task_errs | append $"ca_toolchain verify-parity nix_invocations=($parj.nix_invocations? | default (-1))")
                }
                $sub_ok = ($par.exit_code == 0 and $parj != null)
            }
        } else if $task == "ca_release_seal" {
            if not ("scripts/kiln2_ca_release.nu" | path exists) {
                $task_errs = ($task_errs | append "missing scripts/kiln2_ca_release.nu")
            } else {
                let seal = (^nu scripts/kiln2_ca_release.nu seal --json | complete)
                let sealj = (try-parse-json $seal.stdout)
                if $seal.exit_code != 0 or $sealj == null {
                    $task_errs = ($task_errs | append $"ca_release seal exit=($seal.exit_code)")
                } else {
                    if ($sealj.fsverity_verified? | default false) != true {
                        $task_errs = ($task_errs | append $"ca_release seal fsverity_verified=($sealj.fsverity_verified? | default false)")
                    }
                    let manifest_b3 = ($sealj.release_manifest_cas_b3? | default "")
                    if not ($manifest_b3 | str starts-with "b3:") {
                        $task_errs = ($task_errs | append $"ca_release seal release_manifest_cas_b3=($manifest_b3)")
                    } else {
                        let manifest_hex = ($manifest_b3 | str replace -r '^b3:' '')
                        if ($manifest_hex | str length) != 64 {
                            $task_errs = ($task_errs | append $"ca_release seal manifest_hex len=($manifest_hex | str length)")
                        } else {
                            let mblk = (http-call "GET" $"($ep)/v1/cas/block/($manifest_hex)" --binary)
                            if $mblk.status != 200 {
                                $task_errs = ($task_errs | append $"ca_release manifest cas/block http=($mblk.status)")
                            } else {
                                let got_mhex = (blake3-bin-hex ($mblk.body | into binary))
                                if $got_mhex != $manifest_hex {
                                    $task_errs = ($task_errs | append $"ca_release manifest cas/block blake3 mismatch got=($got_mhex) want=($manifest_hex)")
                                }
                            }
                        }
                    }
                }
                $sub_ok = ($seal.exit_code == 0 and $sealj != null)
            }
        } else if $task == "ca_release_flip" {
            if ("scripts/kiln2_ca_release.nu" | path exists) {
                let store_dir = (discover-kiln2-store-dir)
                if ($store_dir | is-empty) {
                    $task_errs = ($task_errs | append "ca_release flip-gen: failed to discover live /mantle/store kiln2 dir")
                } else {
                    let flip = (^nu scripts/kiln2_ca_release.nu flip-gen --store-dir $store_dir --dry-run --json | complete)
                    let flipj = (try-parse-json $flip.stdout)
                    if $flip.exit_code != 0 or $flipj == null {
                        $task_errs = ($task_errs | append $"ca_release flip-gen dry-run exit=($flip.exit_code)")
                    } else {
                        $sub_ok = true
                    }
                }
            }
        }

        {
            task: $task
            errs: $task_errs
            sharded_state: $sharded_state
            mantle_cas_state: $mantle_cas_state
            sub_ok: $sub_ok
        }
    })

    let by_task = ($results | reduce -f {} {|it, acc| $acc | upsert $it.task $it })
    let errs = ($results | each {|r| $r.errs } | flatten)
    let sharded_state = $by_task.cas_roundtrip.sharded_state
    let mantle_cas_state = $by_task.cas_roundtrip.mantle_cas_state
    let toolchain_state = if not ("scripts/kiln2_ca_toolchain.nu" | path exists) {
        "missing"
    } else if $by_task.ca_toolchain_discover.sub_ok and $by_task.ca_toolchain_parity.sub_ok {
        "ok"
    } else {
        "failed"
    }
    let release_state = if not ("scripts/kiln2_ca_release.nu" | path exists) {
        "missing"
    } else if $by_task.ca_release_seal.sub_ok and $by_task.ca_release_flip.sub_ok {
        "ok"
    } else {
        "failed"
    }

    if ($errs | is-empty) {
        { passed: true, detail: $"cas_roundtrip=ok sharded=($sharded_state) mantle_cas=($mantle_cas_state) toolchain=($toolchain_state) release=($release_state)" }
    } else {
        { passed: false, detail: ($errs | str join "; ") }
    }
}

def resolve-replay-since-turn [ep: string, requested: int]: nothing -> int {
    if $requested > 0 {
        return $requested
    }
    let h = (http-call "GET" $"($ep)/v1/health")
    let hj = (try-parse-json $h.body)
    if $h.status != 200 or $hj == null {
        return 1
    }
    let total_turns = ($hj.trace_turn_count? | default 0)
    let retained = ($hj.redb_log_entries? | default 64)
    let window = if $retained > 128 { 128 } else if $retained > 16 { $retained - 8 } else { 16 }
    let cand = ($total_turns - $window)
    if $cand > 1 { $cand } else { 1 }
}

def "main verify" [
    --endpoint: string = "http://127.0.0.1:8096"
    --socket: string = "/run/kiln2/kiln2.sock"
    --since-turn: int = 0
    --skip-slow-workflows
    --json
] {
    let ep = ($endpoint | str trim --right --char '/')
    let resolved_since_turn = (resolve-replay-since-turn $ep $since_turn)
    let script_dir = ($env.FILE_PWD? | default (pwd))
    let repo_root = if ($script_dir | path basename) == "scripts" {
        $script_dir | path dirname
    } else {
        $script_dir
    }
    cd $repo_root

    let suite_specs = [
        { order: 1, id: "F1_health_and_pqc_iroh", feature: "F1: Health, PQC Iroh, Multi-Raft" }
        { order: 2, id: "F2_claims_lifecycle_and_negative_deny", feature: "F2: Claims UDS Lifecycle & Negative-Deny" }
        { order: 3, id: "F3_prolly_preserves_and_cas", feature: "F3: Prolly, Preserves & CAS" }
        { order: 4, id: "F4_flight_replay_and_oracle_gate", feature: "F4: Flight Replay & Ouroboros Oracle Gate" }
        { order: 5, id: "F5_sovereign_changes_and_merge_train", feature: "F5: Sovereign Changes & Merge Train" }
        { order: 6, id: "F6_cockpit_web_sse_and_steering", feature: "F6: Cockpit Web, SSE & Steering" }
        { order: 7, id: "F7_aspen_wasm_vault_fabric_compute", feature: "F7: Aspen WASM, Vault, Fabric & Compute" }
        { order: 8, id: "F8_lattice_workflows_and_budget_cli", feature: "F8: Lattice Workflows & Budget CLI" }
        { order: 9, id: "F9_mcp_live_uds_jsonrpc", feature: "F9: MCP Live UDS JSON-RPC" }
        { order: 10, id: "F10_otel_preflight_cache_hillclimb_drift", feature: "F10: OTel, Preflight, Cache, Hillclimb & Drift" }
        { order: 11, id: "F11_self_host_enrollment_and_budget_pool", feature: "F11: Self-Host Enrollment & Budget Pool" }
        { order: 12, id: "F12_ouroboros_cairn_self_build_dag", feature: "F12: Ouroboros & Cairn Self-Build DAG" }
        { order: 13, id: "F13_ca_store_native", feature: "F13: CA-Store Native Closure, Toolchain & Sharded CAS" }
    ]

    let checks = (
        $suite_specs
        | par-each --threads 13 {|spec|
            let res = if $spec.order == 1 {
                run-check $spec.id $spec.feature { check-f1 $ep }
            } else if $spec.order == 2 {
                run-check $spec.id $spec.feature { check-f2 $ep $socket }
            } else if $spec.order == 3 {
                run-check $spec.id $spec.feature { check-f3 $ep $socket }
            } else if $spec.order == 4 {
                run-check $spec.id $spec.feature { check-f4 $ep $resolved_since_turn }
            } else if $spec.order == 5 {
                run-check $spec.id $spec.feature { check-f5 $ep $socket }
            } else if $spec.order == 6 {
                run-check $spec.id $spec.feature { check-f6 $ep }
            } else if $spec.order == 7 {
                run-check $spec.id $spec.feature { check-f7 $ep }
            } else if $spec.order == 8 {
                run-check $spec.id $spec.feature { check-f8 $ep }
            } else if $spec.order == 9 {
                run-check $spec.id $spec.feature { check-f9 $ep $socket }
            } else if $spec.order == 10 {
                run-check $spec.id $spec.feature { check-f10 $ep }
            } else if $spec.order == 11 {
                run-check $spec.id $spec.feature { check-f11 $ep }
            } else if $spec.order == 12 {
                run-check $spec.id $spec.feature { check-f12 $skip_slow_workflows }
            } else {
                run-check $spec.id $spec.feature { check-f13 $ep $socket }
            }
            { order: $spec.order, res: $res }
        }
        | sort-by order
        | get res
    )

    let total_count = ($checks | length)
    let passed_count = ($checks | where passed | length)
    let failed_count = ($total_count - $passed_count)
    let ok = ($failed_count == 0)

    let non_claims = [
        "live feature verification probes the running leader and repository at invocation time and does not substitute for multi-node fault-injection DST"
        "skipping slow workflows (--skip-slow-workflows) omits F12 live-gate and cairn validate execution"
        "zero-mock verification validates live control-plane invariants without modifying production merge-train or persistent cluster configuration"
    ]

    let canonical_payload = ({
        schema: $RECEIPT_SCHEMA
        endpoint: $ep
        socket: $socket
        since_turn: $resolved_since_turn
        skip_slow_workflows: $skip_slow_workflows
        ok: $ok
        passed_count: $passed_count
        failed_count: $failed_count
        total_count: $total_count
        checks: ($checks | select id feature passed)
        nix_invocations: 0
        non_claims: $non_claims
    } | to json -r)
    let receipt_digest = (blake3-text $"($RECEIPT_SCHEMA)\u{0}($canonical_payload)")

    let receipt = {
        schema: $RECEIPT_SCHEMA
        endpoint: $ep
        socket: $socket
        since_turn: $resolved_since_turn
        skip_slow_workflows: $skip_slow_workflows
        ok: $ok
        passed_count: $passed_count
        failed_count: $failed_count
        total_count: $total_count
        checks: $checks
        receipt_digest: $receipt_digest
        nix_invocations: 0
        non_claims: $non_claims
    }

    let receipt_cas_b3 = (try {
        let receipt_json = ($receipt | to json -r)
        let cas_put = (http-call "POST" "http://localhost/v1/cas/put" --socket $socket --body $receipt_json --content-type "application/octet-stream")
        let cas_putj = (try-parse-json $cas_put.body)
        if $cas_put.status == 200 and $cas_putj != null {
            let h = ($cas_putj.hash? | default "")
            let hex = ($cas_putj.hex? | default "")
            if ($h | str starts-with "b3:") {
                $h
            } else if ($hex | is-not-empty) {
                $"b3:($hex)"
            } else {
                null
            }
        } else {
            null
        }
    } catch {
        null
    })

    let output_receipt = ($receipt | upsert receipt_cas_b3 $receipt_cas_b3)

    if $json {
        print ($output_receipt | to json -r)
    } else {
        let cas_label = if $receipt_cas_b3 != null { $receipt_cas_b3 } else { "null" }
        print $"kiln2 self-host verify: ok=($ok) passed=($passed_count)/($total_count) digest=($receipt_digest) receipt_cas_b3=($cas_label)"
        for c in $checks {
            let tag = if $c.passed { "PASS" } else { "FAIL" }
            print $"  [($tag)] ($c.id) \(($c.elapsed_ms)ms\): ($c.detail)"
        }
    }

    if not $ok {
        exit 1
    }
}

def main [] {
    print "Usage: kiln2_self_host_verify.nu verify [--endpoint http://127.0.0.1:8096] [--socket /run/kiln2/kiln2.sock] [--since-turn 1571] [--skip-slow-workflows] [--json]"
}
