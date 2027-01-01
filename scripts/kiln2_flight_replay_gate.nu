#!/usr/bin/env nu
# Live production Flight-Recorder replay gate for kiln2.
#
# Fetches live turns from GET <endpoint>/v1/trace/export (and /v1/health),
# replays the exported FlightRecorderCapsule via POST <endpoint>/v1/trace/replay,
# verifies turn-chain continuity and state-digest parity, and emits a
# deterministic BLAKE3-sealed kiln2.flight-replay-gate.v1 receipt.

const RECEIPT_SCHEMA = "kiln2.flight-replay-gate.v1"

def blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --num-threads 1 --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    $"b3:($out.stdout | str trim)"
}

def check-turn-chain [turns: list<record>, expected_final_digest: string]: nothing -> record {
    let n = ($turns | length)
    if $n == 0 {
        return { valid: true, breaks: 0, final_turn_matches_export: true }
    }
    mut breaks = 0
    if $n > 1 {
        for idx in 1..($n - 1) {
            let prev = ($turns | get ($idx - 1))
            let curr = ($turns | get $idx)
            let prev_post = ($prev.post_state_digest? | default "")
            let curr_pre = ($curr.pre_state_digest? | default "")
            if $prev_post != $curr_pre {
                $breaks = $breaks + 1
            }
        }
    }
    let last_post = ($turns | last | get -o post_state_digest | default "")
    let final_matches = ($last_post == $expected_final_digest)
    {
        valid: ($breaks == 0 and $final_matches)
        breaks: $breaks
        final_turn_matches_export: $final_matches
    }
}

def "main verify" [
    --endpoint: string = "http://127.0.0.1:8096"
    --max-turns: int = 500
    --since-turn: int = 0
    --seeds: int = 5
    --ops: int = 4200
    --dst-passed
    --kiln2-bin: string = ""
    --json
] {
    if $max_turns < 1 {
        error make { msg: $"--max-turns must be >= 1, got ($max_turns)" }
    }
    if $since_turn < 0 {
        error make { msg: $"--since-turn must be >= 0, got ($since_turn)" }
    }
    let ep = ($endpoint | str trim --right --char '/')

    let health = (http get $"($ep)/v1/health")
    let live_state_digest = ($health.state_digest? | default "")
    let trace_turn_count = ($health.trace_turn_count? | default 0)
    let redb_log_entries = ($health.redb_log_entries? | default 0)
    let cluster = ($health.cluster? | default "unknown")

    let effective_window = if ($redb_log_entries > 1 and $trace_turn_count > $redb_log_entries) {
        [$max_turns, ($redb_log_entries - 1)] | math min
    } else {
        $max_turns
    }
    let anchor_turn = if $since_turn > 0 {
        $since_turn
    } else if $trace_turn_count > $effective_window {
        $trace_turn_count - $effective_window
    } else {
        0
    }

    let export_url = if $anchor_turn > 0 {
        $"($ep)/v1/trace/export?since=($anchor_turn)"
    } else {
        $"($ep)/v1/trace/export"
    }
    let capsule = (http get $export_url)
    let exported_turns = ($capsule.turns? | default [])
    let exported_turn_count = ($capsule.turn_count? | default ($exported_turns | length))
    let export_final_digest = ($capsule.final_state_digest? | default "")
    let chain = (check-turn-chain $exported_turns $export_final_digest)

    let replay = (http post --content-type application/json --allow-errors $"($ep)/v1/trace/replay" $capsule)
    let replay_ok = ($replay.ok? | default false)
    let replay_deterministic = ($replay.deterministic? | default false)
    let merkle_chain_valid = ($replay.merkle_chain_valid? | default false)
    let preserves_evidence_valid = ($replay.preserves_evidence_valid? | default false)
    let replayed_turns = ($replay.replayed_turns? | default 0)
    let replay_final_digest = ($replay.final_state_digest? | default "")
    let first_divergence_turn = ($replay.first_divergence_turn? | default null)

    let digest_parity = (
        ($replay_final_digest | is-not-empty)
        and ($replay_final_digest == $export_final_digest)
    )
    let turns_parity = ($replayed_turns == $exported_turn_count)
    let replay_verified = (
        $replay_ok
        and $replay_deterministic
        and $merkle_chain_valid
        and $preserves_evidence_valid
        and $chain.valid
        and $digest_parity
        and $turns_parity
        and ($first_divergence_turn == null)
    )

    let non_claims = [
        "live flight-recorder replay verifies the exported capsule window against /v1/trace/replay and does not prove absence of divergence prior to the retained Redb base-envelope window"
        "concurrent Raft commits arriving between /v1/health and /v1/trace/export may advance live_state_digest ahead of export_final_state_digest"
        "read-only replay verification does not mutate cluster state or replace multi-node consensus fault-injection DST"
    ]

    let canonical_payload = ({
        schema: $RECEIPT_SCHEMA
        endpoint: $ep
        cluster: $cluster
        since_turn: $anchor_turn
        max_turns_requested: $max_turns
        turns_verified: $replayed_turns
        live_state_digest: $live_state_digest
        export_final_state_digest: $export_final_digest
        replay_final_state_digest: $replay_final_digest
        capsule_digest: ($capsule.capsule_digest? | default "")
        preserves_evidence_digest: ($replay.preserves_evidence_digest? | default "")
        merkle_chain_valid: $merkle_chain_valid
        preserves_evidence_valid: $preserves_evidence_valid
        local_turn_chain_valid: $chain.valid
        replay_verified: $replay_verified
        nix_invocations: 0
        non_claims: $non_claims
    } | to json -r)
    let receipt_digest = (blake3-text $"($RECEIPT_SCHEMA)\u{0}($canonical_payload)")

    let oracle_gate_passed = ($replay_verified and ($replayed_turns > 0))
    let differential_oracle_receipt = if ($dst_passed and $oracle_gate_passed) {
        let bin = if ($kiln2_bin | is-not-empty) { $kiln2_bin } else { "kiln2" }
        let oracle_out = (^$bin oracle-receipt --suite $RECEIPT_SCHEMA --seeds $seeds --ops $ops --dst-passed --turns $replayed_turns | complete)
        if $oracle_out.exit_code != 0 {
            error make { msg: $"kiln2 oracle-receipt failed: ($oracle_out.stderr | str trim)" }
        }
        $oracle_out.stdout | from json
    } else {
        let oracle_payload = ({
            oracle_suite_id: $RECEIPT_SCHEMA
            replay_verified: $replay_verified
            replay_turns_verified: $replayed_turns
            replay_final_state_digest: $replay_final_digest
            capsule_digest: ($capsule.capsule_digest? | default "")
            gate_passed: $oracle_gate_passed
        } | to json -r)
        let oracle_receipt_digest = (blake3-text $"kiln2.differential-oracle-receipt.v1\u{0}($oracle_payload)")
        {
            oracle_suite_id: $RECEIPT_SCHEMA
            replay_verified: $replay_verified
            replay_turns_verified: $replayed_turns
            replay_final_state_digest: $replay_final_digest
            capsule_digest: ($capsule.capsule_digest? | default "")
            gate_passed: $oracle_gate_passed
            receipt_digest: $oracle_receipt_digest
        }
    }

    let receipt = {
        schema: $RECEIPT_SCHEMA
        endpoint: $ep
        cluster: $cluster
        since_turn: $anchor_turn
        max_turns_requested: $max_turns
        turns_verified: $replayed_turns
        live_state_digest: $live_state_digest
        export_final_state_digest: $export_final_digest
        replay_final_state_digest: $replay_final_digest
        capsule_digest: ($capsule.capsule_digest? | default "")
        preserves_evidence_digest: ($replay.preserves_evidence_digest? | default "")
        merkle_chain_valid: $merkle_chain_valid
        preserves_evidence_valid: $preserves_evidence_valid
        local_turn_chain_valid: $chain.valid
        first_divergence_turn: $first_divergence_turn
        replay_verified: $replay_verified
        receipt_digest: $receipt_digest
        differential_oracle_receipt: $differential_oracle_receipt
        nix_invocations: 0
        non_claims: $non_claims
    }

    if $json {
        print ($receipt | to json -r)
    } else {
        print $"flight-replay-gate: replay_verified=($replay_verified) turns_verified=($replayed_turns) digest=($receipt_digest)"
    }

    if not $replay_verified {
        error make { msg: $"flight-recorder replay verification failed: first_divergence_turn=($first_divergence_turn)" }
    }
    if $replayed_turns <= 0 {
        error make { msg: $"flight-recorder replay verification failed: expected turns_verified > 0, got ($replayed_turns)" }
    }
}

def main [] {
    print "Usage: kiln2_flight_replay_gate.nu verify [--endpoint http://127.0.0.1:8096] [--max-turns 500] [--since-turn 0] [--seeds 5] [--ops 4200] [--dst-passed] [--kiln2-bin ''] [--json]"
}
