# Shared Cairn Complexity Budget Classifier (`kiln2_cairn_budget_lib.nu`).
#
# Provides the single shared `kiln2 cairn-budget` CLI probe and budget classifier
# (with deterministic pure-Nushell fallback matching
# `kiln_lattice_compiler::speculative_dispatch::classify_cairn_budget`) used by
# `kiln2_cairn_splitter.nu` and `kiln2_worker_pool.nu`.

export const CAIRN_BUDGET_SCHEMA = "kiln2.cairn-budget.v1"
export const MAX_SINGLE_WORKER_TASKS = 10
export const MAX_SINGLE_WORKER_CRATES = 6
export const MAX_SINGLE_WORKER_COMPILE_SECS = 420

def div-ceil [num: int, den: int]: nothing -> int {
    if $num <= 0 {
        return 0
    }
    (($num + $den - 1) // $den)
}

def clamp-int [val: int, lo: int, hi: int]: nothing -> int {
    if $val < $lo {
        $lo
    } else if $val > $hi {
        $hi
    } else {
        $val
    }
}

# Probe whether the given `kiln2` binary supports the `cairn-budget` subcommand.
export def probe-kiln2-cairn-budget [kiln2_bin: string]: nothing -> bool {
    if ($kiln2_bin | is-empty) {
        return false
    }
    let res = (try {
        ^$kiln2_bin cairn-budget --tasks 1 --crates 1 --est-secs 1 | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "" }
    })
    if $res.exit_code != 0 {
        return false
    }
    let doc = (try { $res.stdout | from json } catch { {} })
    (($doc.schema? | default "") == $CAIRN_BUDGET_SCHEMA)
}

# Classify a Cairn change's complexity budget via `kiln2 cairn-budget`, falling back
# to the deterministic pure-Nushell classifier if the binary is unavailable.
export def classify-cairn-budget [
    unchecked_tasks: int
    crate_count: int
    est_compile_secs: int
    kiln2_bin: string = ""
]: nothing -> record {
    if ($kiln2_bin | is-not-empty) {
        let res = (try {
            ^$kiln2_bin cairn-budget --tasks ($unchecked_tasks | into string) --crates ($crate_count | into string) --est-secs ($est_compile_secs | into string) | complete
        } catch {
            { exit_code: 1, stdout: "", stderr: "" }
        })
        if $res.exit_code == 0 {
            let doc = (try { $res.stdout | from json } catch { {} })
            if ($doc.schema? | default "") == $CAIRN_BUDGET_SCHEMA {
                if ($doc.single_worker_ready? | default false) {
                    return {
                        verdict: "single_worker_ready"
                        split_recommended: false
                        suggested_slices: (if $unchecked_tasks > 0 { 1 } else { 0 })
                        reason: "within_single_worker_budget"
                        classifier: "kiln2_cli"
                    }
                }
                let sr = ($doc.verdict?.split_recommended? | default {})
                return {
                    verdict: "split_recommended"
                    split_recommended: true
                    suggested_slices: ($sr.suggested_slices? | default 2 | into int)
                    reason: ($sr.reason? | default "budget_exceeded")
                    classifier: "kiln2_cli"
                }
            }
        }
    }

    if ($unchecked_tasks <= $MAX_SINGLE_WORKER_TASKS) and ($crate_count <= $MAX_SINGLE_WORKER_CRATES) and ($est_compile_secs <= $MAX_SINGLE_WORKER_COMPILE_SECS) {
        return {
            verdict: "single_worker_ready"
            split_recommended: false
            suggested_slices: (if $unchecked_tasks > 0 { 1 } else { 0 })
            reason: "within_single_worker_budget"
            classifier: "nushell_fallback"
        }
    }

    let by_tasks = (div-ceil $unchecked_tasks 4)
    let by_crates = (div-ceil $crate_count 4)
    let by_compile = (div-ceil $est_compile_secs 240)
    let max_ab = if $by_tasks > $by_crates { $by_tasks } else { $by_crates }
    let max_all = if $max_ab > $by_compile { $max_ab } else { $by_compile }
    let suggested = (clamp-int $max_all 2 6)
    let reason = if $unchecked_tasks > $MAX_SINGLE_WORKER_TASKS {
        "unchecked_tasks_exceeds_budget"
    } else if $crate_count > $MAX_SINGLE_WORKER_CRATES {
        "crate_count_exceeds_budget"
    } else {
        "est_compile_secs_exceeds_budget"
    }
    {
        verdict: "split_recommended"
        split_recommended: true
        suggested_slices: $suggested
        reason: $reason
        classifier: "nushell_fallback"
    }
}
