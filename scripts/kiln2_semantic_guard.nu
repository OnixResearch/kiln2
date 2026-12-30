#!/usr/bin/env nu
# Pure-Nushell Vein/Mneme semantic conflict predictor for OnixResearch/kiln2.
#
# Predicts both direct claim overlaps and cross-file semantic coupling warnings
# before an agent edits files, combining live kiln2 claims (`GET /v1/claims`),
# Vein/Kamacite schema & Mneme architecture boundaries, and `deploy/projects.ncl`
# tier/coupling metadata.
#
# Usage:
#   nu scripts/kiln2_semantic_guard.nu check --repo <org/name> --files <csv> \
#      [--session <id>] [--endpoint http://127.0.0.1:8096] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"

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

def path-is-prefix [prefix: string, candidate: string]: nothing -> bool {
    let p = ($prefix | str trim --char '/')
    let c = ($candidate | str trim --char '/')
    if ($p | is-empty) or ($c | is-empty) {
        return false
    }
    if ($c | str starts-with $p) {
        let rest = ($c | str substring ($p | str length)..)
        $rest | str starts-with "/"
    } else {
        false
    }
}

def path-matches-prefix [prefix: string, candidate: string]: nothing -> bool {
    let p = ($prefix | str trim --char '/')
    let c = ($candidate | str trim --char '/')
    if ($p | is-empty) or ($c | is-empty) {
        return false
    }
    ($c == $p) or (path-is-prefix $p $c) or (path-is-prefix $c $p)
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
        { target: "", unit: ($trimmed | str trim --right --char '/') }
    }
}

def scope-overlaps [a: record, b: record]: nothing -> bool {
    if ($a.target != $b.target) or ($a.target | is-empty) {
        return false
    }
    ($a.unit == ".") or ($b.unit == ".") or ($a.unit == $b.unit) or (path-is-prefix $a.unit $b.unit) or (path-is-prefix $b.unit $a.unit)
}

def normalize-repo-file [repo: string, raw_file: string]: nothing -> string {
    let trimmed = ($raw_file | str trim)
    if ($trimmed | is-empty) {
        return ""
    }
    if ($trimmed | str starts-with "/") or ($trimmed | str starts-with "~") {
        let expanded = ($trimmed | path expand --no-symlink)
        let repo_parts = ($repo | split row "/" --number 2)
        if ($repo_parts | length) == 2 {
            let expected_root = ($env.HOME | path join "git" ($repo_parts | get 0) ($repo_parts | get 1) | path expand --no-symlink)
            if (path-is-prefix $expected_root $expanded) {
                return ($expanded | str substring (($expected_root | str length) + 1)..)
            }
        }
    }
    $trimmed | str trim --left --char '.' | str trim --char '/'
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

def parse-ncl-string-value [line: string, key: string]: nothing -> string {
    $line
    | str trim
    | str replace $"($key) = " ""
    | str trim --right --char ','
    | str trim --char '"'
}

def parse-ncl-bool-value [line: string, key: string]: nothing -> bool {
    let val = (
        $line
        | str trim
        | str replace $"($key) = " ""
        | str trim --right --char ','
        | str trim
    )
    $val == "true"
}

def load-project-policy [repo: string]: nothing -> record {
    let default_policy = {
        enrolled: false
        repo: $repo
        tier: "unknown"
        vein_octet_enabled: false
        mneme_enabled: false
        cairn_enabled: false
        mantle_native: false
        claim_units: []
    }
    let manifest = (projects-manifest-path)
    if ($manifest | is-empty) {
        return $default_policy
    }
    let lines = try { open --raw $manifest | lines } catch { [] }
    mut in_target = false
    mut in_units = false
    mut found = false
    mut tier = "unknown"
    mut vein_octet_enabled = false
    mut mneme_enabled = false
    mut cairn_enabled = false
    mut mantle_native = false
    mut claim_units: list<string> = []

    for line in $lines {
        let t = ($line | str trim)
        if ($t | str starts-with "repo = ") {
            if $in_target {
                break
            }
            let repo_val = (parse-ncl-string-value $t "repo")
            $in_target = ($repo_val == $repo)
            if $in_target {
                $found = true
            }
            $in_units = false
        } else if $in_target {
            if $in_units {
                if ($t | str starts-with "]") {
                    $in_units = false
                } else {
                    let cleaned = ($t | str trim --right --char ',' | str trim --char '"')
                    if ($cleaned | is-not-empty) and (not ($cleaned | str starts-with "#")) {
                        $claim_units = ($claim_units | append $cleaned)
                    }
                }
            } else if ($t | str starts-with "claim_units = [") {
                $in_units = true
            } else if ($t | str starts-with "tier = ") {
                $tier = (parse-ncl-string-value $t "tier")
            } else if ($t | str starts-with "vein_octet_enabled = ") {
                $vein_octet_enabled = (parse-ncl-bool-value $t "vein_octet_enabled")
            } else if ($t | str starts-with "mneme_enabled = ") {
                $mneme_enabled = (parse-ncl-bool-value $t "mneme_enabled")
            } else if ($t | str starts-with "cairn_enabled = ") {
                $cairn_enabled = (parse-ncl-bool-value $t "cairn_enabled")
            } else if ($t | str starts-with "mantle_native = ") {
                $mantle_native = (parse-ncl-bool-value $t "mantle_native")
            }
        }
    }

    if not $found {
        return $default_policy
    }
    {
        enrolled: true
        repo: $repo
        tier: $tier
        vein_octet_enabled: $vein_octet_enabled
        mneme_enabled: $mneme_enabled
        cairn_enabled: $cairn_enabled
        mantle_native: $mantle_native
        claim_units: $claim_units
    }
}

def resolve-claim-unit [claim_units: list<string>, rel_path: string]: nothing -> string {
    let clean_rel = ($rel_path | str trim --char '/')
    if ($clean_rel | is-empty) or ($clean_rel == ".") {
        return "."
    }
    mut best = ""
    for u in $claim_units {
        let cu = ($u | str trim --char '/')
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
    if ($segs | is-empty) { "." } else { $segs | get 0 }
}

def semantic-domain-catalog []: nothing -> list<record> {
    [
        {
            id: "vein-cross-language-schema"
            kind: "vein-contract"
            severity: "high"
            description: "Vein/Kamacite cross-language DTO, schema, and projection contract boundary"
            prefixes: [
                "contracts"
                "schemas"
                "crates/kiln-domain"
                "crates/kiln-projections"
                "crates/lattice-workflow-contract"
                "crates/mantle-store-contract"
                "crates/cairn-gate-contract"
                "crates/vein-core"
                "crates/octet-architecture-ir"
                "src/blueprint"
            ]
        }
        {
            id: "mneme-architecture-invariants"
            kind: "mneme-boundary"
            severity: "high"
            description: "Mneme epistemic architecture and constitutional invariant boundary"
            prefixes: [
                "docs/architecture.mneme"
                "crates/kiln-domain"
                "crates/kiln-aspen-actors"
                "crates/kiln-conformance"
                "checks"
                "verification"
                "cairn-policy"
            ]
        }
        {
            id: "aspen-raft-state-model"
            kind: "state-schema"
            severity: "high"
            description: "Aspen Multi-Raft dataspace state, claim lease, and persistence schema boundary"
            prefixes: [
                "crates/kiln-domain"
                "crates/kiln-aspen-actors"
                "crates/kiln-cli"
                "crates/aspen-core"
                "crates/molten-dataspace-core"
                "crates/molten-raft-core"
                "crates/molten-raft-runtime"
                "aspen.ncl"
            ]
        }
        {
            id: "lattice-workflow-contract"
            kind: "workflow-contract"
            severity: "medium"
            description: "Lattice workflow DAG compiler and orchestration contract boundary"
            prefixes: [
                "workflows"
                "crates/kiln-lattice-compiler"
                "crates/lattice-core"
                "crates/lattice-workflow-contract"
                "contracts/ouroboros-contracts.ncl"
            ]
        }
        {
            id: "forge-ingress-authority"
            kind: "forge-contract"
            severity: "medium"
            description: "Single-writer GitHub/Radicle forge ingress and replay-ledger boundary"
            prefixes: [
                "crates/kiln-forge-github"
                "crates/kiln-forge-radicle"
                "crates/kiln-domain"
                "crates/kiln-cli"
            ]
        }
        {
            id: "fleet-deploy-enrollment"
            kind: "deploy-topology"
            severity: "medium"
            description: "Multi-repo enrollment manifest, claim units, and deployment topology boundary"
            prefixes: [
                "deploy"
                "deploy/projects.ncl"
                "scripts/fleet_enroll.nu"
                "scripts/fleet_projects.nu"
                "scripts/kiln2_claim_hook.nu"
                "scripts/kiln2_harness_hook.nu"
                "scripts/kiln2_semantic_guard.nu"
                "mantle.ncl"
            ]
        }
    ]
}

def domains-for-path [rel_path: string, policy: record]: nothing -> list<record> {
    let clean = ($rel_path | str trim --char '/')
    if ($clean | is-empty) {
        return []
    }
    let catalog = (semantic-domain-catalog)
    mut matched: list<record> = []
    for d in $catalog {
        let hit = if ($clean == ".") {
            true
        } else {
            $d.prefixes | any {|p| path-matches-prefix $p $clean }
        }
        if $hit {
            # Elevate severity or annotate based on deploy/projects.ncl flags
            let applies_vein = ($d.kind == "vein-contract") and $policy.vein_octet_enabled
            let applies_mneme = ($d.kind == "mneme-boundary") and $policy.mneme_enabled
            $matched = ($matched | append {
                id: $d.id
                kind: $d.kind
                severity: $d.severity
                description: $d.description
                repo_flag_enforced: ($applies_vein or $applies_mneme)
            })
        }
    }
    $matched
}

def is-core-infra-coupled-path [rel_path: string]: nothing -> bool {
    let clean = ($rel_path | str trim --char '/')
    (
        ($clean | str starts-with "crates/")
        or ($clean | str starts-with "contracts")
        or ($clean | str starts-with "schemas")
        or ($clean | str starts-with "deploy")
        or ($clean == "docs/architecture.mneme")
        or ($clean == "Cargo.toml")
    )
}

def kiln2-get-safe [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 2sec --redirect-mode error $url)
        if $resp.status >= 200 and $resp.status < 300 {
            { ok: true, status: $resp.status, body: $resp.body, error: "" }
        } else {
            { ok: false, status: $resp.status, body: $resp.body, error: $"http status ($resp.status)" }
        }
    } catch {|err|
        { ok: false, status: 0, body: null, error: ($err.msg? | default "endpoint unreachable") }
    }
}

# Predict direct claim conflicts and Vein/Mneme/tier semantic coupling warnings for a set of files.
def "main check" [
    --repo: string          # Target repository slug (<org>/<name>, e.g. OnixResearch/kiln2)
    --files: string         # Comma-separated list of repo-relative or absolute file paths
    --session: string       # Current agent session_id (excluded as self; others treated as foreign)
    --endpoint: string      # kiln2 HTTP endpoint (default http://127.0.0.1:8096)
    --json                  # Emit machine-readable JSON verdict
] {
    let repo_slug = ($repo | default "" | str trim)
    let raw_files = ($files | default "" | str trim)
    if ($repo_slug | is-empty) or ($raw_files | is-empty) {
        print -e "check requires --repo <org/name> and --files <csv>"
        exit 1
    }

    let base = (resolve-endpoint $endpoint)
    let my_session = (
        normalize-session-id (
            $session
            | default ($env.KILN2_SESSION? | default ($env.KILN2_HOLDER? | default ""))
        )
    )
    let policy = (load-project-policy $repo_slug)

    let req_files = (
        $raw_files
        | split row ","
        | each {|f| normalize-repo-file $repo_slug $f }
        | where {|f| $f | is-not-empty }
        | uniq
    )
    if ($req_files | is-empty) {
        print -e "check requires at least one non-empty file path in --files"
        exit 1
    }

    let claims_res = (kiln2-get-safe $"($base)/v1/claims")
    let all_claims = if $claims_res.ok {
        $claims_res.body.claims? | default []
    } else {
        []
    }

    # Filter to foreign claims that have at least one scope on this repo
    mut foreign_claims: list<record> = []
    for c in $all_claims {
        let c_sess = (normalize-session-id ($c.session_id? | default ""))
        if ($my_session | is-not-empty) and ($c_sess == $my_session) {
            continue
        }
        let repo_scopes = (
            ($c.scopes? | default [])
            | each {|s| parse-scope-str ($s | into string) }
            | where {|sc| $sc.target == $repo_slug }
        )
        if ($repo_scopes | is-not-empty) {
            $foreign_claims = ($foreign_claims | append {
                claim_id: ($c.claim_id? | default "")
                session_id: $c_sess
                host: ($c.host? | default "")
                expires_at_ms: ($c.expires_at_ms? | default 0)
                purpose: ($c.purpose? | default "")
                scopes: $repo_scopes
            })
        }
    }

    mut analyzed_files: list<record> = []
    mut direct_conflicts: list<record> = []
    mut semantic_warnings: list<record> = []
    mut seen_warning_keys: list<string> = []

    for f in $req_files {
        let f_unit = (resolve-claim-unit $policy.claim_units $f)
        let f_domains = (domains-for-path $f $policy)
        $analyzed_files = ($analyzed_files | append {
            path: $f
            unit: $f_unit
            domains: ($f_domains | get id)
        })

        let want_scope = { target: $repo_slug, unit: $f }
        for fc in $foreign_claims {
            for fsc in $fc.scopes {
                if (scope-overlaps $fsc $want_scope) {
                    $direct_conflicts = ($direct_conflicts | append {
                        file: $f
                        unit: $f_unit
                        claim_id: $fc.claim_id
                        foreign_session_id: $fc.session_id
                        foreign_host: $fc.host
                        foreign_scope: $"($fsc.target) ($fsc.unit)"
                        expires_at_ms: $fc.expires_at_ms
                    })
                } else {
                    # Disjoint files/scopes: check Vein/Mneme schema boundaries & tier coupling
                    let fc_domains = (domains-for-path $fsc.unit $policy)
                    let fc_domain_ids = ($fc_domains | get id)
                    for fd in $f_domains {
                        if ($fd.id in $fc_domain_ids) {
                            let wkey = $"($f)|($fc.claim_id)|($fsc.unit)|($fd.id)"
                            if ($wkey not-in $seen_warning_keys) {
                                $seen_warning_keys = ($seen_warning_keys | append $wkey)
                                $semantic_warnings = ($semantic_warnings | append {
                                    rule: $fd.id
                                    kind: $fd.kind
                                    severity: $fd.severity
                                    file: $f
                                    unit: $f_unit
                                    foreign_claim_id: $fc.claim_id
                                    foreign_session_id: $fc.session_id
                                    foreign_host: $fc.host
                                    foreign_scope: $"($fsc.target) ($fsc.unit)"
                                    repo_tier: $policy.tier
                                    reason: $"Requested file '($f)' and foreign claim '($fsc.unit)' touch different files sharing ($fd.description)"
                                })
                            }
                        }
                    }

                    # Same claim_unit sibling warning (disjoint files under same deploy/projects.ncl unit)
                    let fc_unit = (resolve-claim-unit $policy.claim_units $fsc.unit)
                    if ($f_unit == $fc_unit) and ($f_unit != ".") {
                        let wkey = $"($f)|($fc.claim_id)|($fsc.unit)|shared-claim-unit"
                        if ($wkey not-in $seen_warning_keys) {
                            $seen_warning_keys = ($seen_warning_keys | append $wkey)
                            $semantic_warnings = ($semantic_warnings | append {
                                rule: "shared-claim-unit"
                                kind: "projects-ncl-unit-coupling"
                                severity: "medium"
                                file: $f
                                unit: $f_unit
                                foreign_claim_id: $fc.claim_id
                                foreign_session_id: $fc.session_id
                                foreign_host: $fc.host
                                foreign_scope: $"($fsc.target) ($fsc.unit)"
                                repo_tier: $policy.tier
                                reason: $"Requested file '($f)' and foreign claim '($fsc.unit)' reside in the same deploy/projects.ncl claim unit '($f_unit)'"
                            })
                        }
                    }

                    # Core-infra tier coupling rule from deploy/projects.ncl
                    if ($policy.tier == "core-infra") and (is-core-infra-coupled-path $f) and (is-core-infra-coupled-path $fsc.unit) {
                        let wkey = $"($f)|($fc.claim_id)|($fsc.unit)|tier-core-infra-coupling"
                        if ($wkey not-in $seen_warning_keys) {
                            $seen_warning_keys = ($seen_warning_keys | append $wkey)
                            $semantic_warnings = ($semantic_warnings | append {
                                rule: "tier-core-infra-coupling"
                                kind: "projects-ncl-tier-coupling"
                                severity: "medium"
                                file: $f
                                unit: $f_unit
                                foreign_claim_id: $fc.claim_id
                                foreign_session_id: $fc.session_id
                                foreign_host: $fc.host
                                foreign_scope: $"($fsc.target) ($fsc.unit)"
                                repo_tier: $policy.tier
                                reason: $"Core-infra repo ($repo_slug) concurrent edits to '($f)' and '($fsc.unit)' may couple shared interfaces or workspace build artifacts"
                            })
                        }
                    }
                }
            }
        }
    }

    mut non_claims = [
        "semantic_guard predicts static path, Vein/Kamacite schema-domain, Mneme boundary, and deploy/projects.ncl tier-coupling risks; it does not run full rustc compilation or Vein AST diffing"
        "absence of semantic_warnings does not guarantee zero merge conflicts or runtime behavioral compatibility"
        "check is strictly read-only and does not acquire, touch, renew, or release any kiln2 claims"
    ]
    if not $claims_res.ok {
        $non_claims = ($non_claims | append $"kiln2 claims endpoint ($base)/v1/claims was unreachable (($claims_res.error)); foreign claims could not be verified live")
    }

    let ok = ($direct_conflicts | is-empty)
    let report = {
        schema: "kiln2.semantic-guard.v1"
        ok: $ok
        repo: $repo_slug
        session_id: $my_session
        endpoint: $base
        claims_reachable: $claims_res.ok
        project_policy: {
            enrolled: $policy.enrolled
            tier: $policy.tier
            vein_octet_enabled: $policy.vein_octet_enabled
            mneme_enabled: $policy.mneme_enabled
            cairn_enabled: $policy.cairn_enabled
            mantle_native: $policy.mantle_native
        }
        requested_files: $analyzed_files
        active_foreign_claims: ($foreign_claims | length)
        direct_conflicts: $direct_conflicts
        semantic_warnings: $semantic_warnings
        non_claims: $non_claims
    }

    if $json {
        print ($report | to json)
    } else {
        print $"kiln2 semantic guard: repo=($repo_slug) tier=($policy.tier) ok=($ok) direct_conflicts=($direct_conflicts | length) semantic_warnings=($semantic_warnings | length)"
        for dc in $direct_conflicts {
            print $"  [DIRECT CONFLICT] ($dc.file) overlaps ($dc.foreign_scope) held by ($dc.foreign_session_id)@($dc.foreign_host) (($dc.claim_id))"
        }
        for sw in $semantic_warnings {
            print $"  [SEMANTIC WARNING: ($sw.severity)/($sw.rule)] ($sw.reason) [($sw.foreign_claim_id) by ($sw.foreign_session_id)]"
        }
    }

    if not $ok {
        exit 2
    }
}

# Pure-Nushell Vein/Mneme semantic conflict predictor for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_semantic_guard.nu check --repo <org/name> --files <csv> [--session <id>] [--endpoint http://127.0.0.1:8096] [--json]"
}
