#!/usr/bin/env nu
# Zero-Config Rust Repository Auto-Plan & Typed Lattice DAG Emitter (Pillar #5).
#
# Inspects any Rust repository (Cargo.toml, workspace members, binaries, tests,
# .cairn/, workflows/) with zero Nix invocations and zero repository mutations,
# synthesizing narrow Kiln claim units, deterministic verification stages, a
# BLAKE3 plan digest, and an optional self-contained typed Lattice Nickel DAG.
#
# Subcommands:
#   - plan <repo_dir> [--json]
#   - emit-lattice <repo_dir> [--out <path>] [--json]
#
# Zero Python/POSIX, zero Nix invocations, zero gh pr calls, zero hardcoded
# user home paths, and mandatory non-empty non_claims.

const NIX_INVOCATIONS = 0
const GITHUB_PR_USED = false

const AUTO_PLAN_NON_CLAIMS = [
    "auto-plan performs static Cargo manifest and filesystem inspection only; it does not execute cargo builds, tests, or clippy gates"
    "narrow claim_units are synthesized from workspace member and directory structure and do not acquire or verify active Kiln leases"
    "emit-lattice generates a static typed Lattice Nickel DAG preview without mutating the target repository unless --out is explicitly provided"
]

def b3-digest-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim | str lowercase)
    $"b3:($hex)"
}

def sanitize-slug [raw: string]: nothing -> string {
    $raw
    | str trim
    | str lowercase
    | str replace --all --regex '[^a-z0-9_-]+' '-'
    | str trim --char '-'
}

def parse-repo-from-url [url: string]: nothing -> string {
    let u = ($url | str trim | str replace --regex '\.git$' '')
    if ($u | is-empty) {
        return ""
    }
    if ($u | str contains ":") and (not ($u | str contains "://")) {
        let after_colon = ($u | split row ":" | last | str trim --left --char '/')
        let parts = ($after_colon | split row "/")
        if ($parts | length) >= 2 {
            let n = ($parts | length)
            return $"($parts | get ($n - 2))/($parts | get ($n - 1))"
        }
    }
    let parts = ($u | split row "/" | where {|p| ($p | is-not-empty) })
    let n = ($parts | length)
    if $n >= 2 {
        return $"($parts | get ($n - 2))/($parts | get ($n - 1))"
    }
    ""
}

def infer-repo-name [repo_dir: string, root_toml: record]: nothing -> string {
    let git_res = (^git -C $repo_dir remote get-url origin | complete)
    if $git_res.exit_code == 0 {
        let from_origin = (parse-repo-from-url $git_res.stdout)
        if ($from_origin | is-not-empty) {
            return $from_origin
        }
    }
    let pkg_repo = ($root_toml.package?.repository? | default "" | into string)
    if ($pkg_repo | is-not-empty) {
        let from_pkg = (parse-repo-from-url $pkg_repo)
        if ($from_pkg | is-not-empty) {
            return $from_pkg
        }
    }
    let expanded = ($repo_dir | path expand)
    let base = ($expanded | path basename)
    let parent = ($expanded | path dirname | path basename)
    if ($parent | is-not-empty) and ($parent != "/") {
        $"($parent)/($base)"
    } else {
        $base
    }
}

def expand-member-patterns [repo_dir: string, raw_members: list<string>, excludes: list<string>]: nothing -> list<string> {
    mut resolved = []
    for pat in $raw_members {
        let clean = ($pat | str trim | str trim --right --char '/')
        if ($clean | is-empty) { continue }
        if ($clean | str contains "*") or ($clean | str contains "?") {
            let full_glob = ($repo_dir | path join $clean)
            let matches = (try { glob $full_glob } catch { [] })
            for m in $matches {
                let cargo_path = ($m | path join "Cargo.toml")
                if ($cargo_path | path exists) {
                    let rel = ($m | path relative-to $repo_dir)
                    $resolved = ($resolved | append $rel)
                }
            }
        } else {
            let cargo_path = ($repo_dir | path join $clean "Cargo.toml")
            if ($cargo_path | path exists) {
                $resolved = ($resolved | append $clean)
            }
        }
    }
    let excl_clean = ($excludes | each {|e| $e | str trim | str trim --right --char '/' })
    $resolved
    | where {|m| not ($m in $excl_clean) }
    | uniq
    | sort
}

def inspect-crate [repo_dir: string, rel_path: string, workspace_edition: string]: nothing -> record {
    let crate_dir = if $rel_path == "." {
        $repo_dir
    } else {
        $repo_dir | path join $rel_path
    }
    let cargo_file = ($crate_dir | path join "Cargo.toml")
    let doc = (open $cargo_file)
    let pkg = ($doc.package? | default {})
    let fallback_name = if $rel_path == "." {
        $repo_dir | path basename
    } else {
        $rel_path | path basename
    }
    let crate_name = ($pkg.name? | default $fallback_name | into string)
    let raw_edition = ($pkg.edition? | default $workspace_edition)
    let edition = if ($raw_edition | describe | str starts-with "record") {
        $workspace_edition
    } else {
        $raw_edition | into string
    }

    let has_lib = (($crate_dir | path join "src" "lib.rs" | path exists) or (($doc.lib? | default null) != null))

    mut bins = []
    if ($crate_dir | path join "src" "main.rs" | path exists) {
        let bin_rel = if $rel_path == "." { "src/main.rs" } else { $"($rel_path)/src/main.rs" }
        $bins = ($bins | append { name: $crate_name, path: $bin_rel })
    }
    let src_bin_dir = ($crate_dir | path join "src" "bin")
    if ($src_bin_dir | path exists) {
        let bin_files = (try { ls $src_bin_dir | where type == file | get name } catch { [] })
        for bf in $bin_files {
            if ($bf | str ends-with ".rs") {
                let bname = ($bf | path parse | get stem)
                let brel = ($bf | path relative-to $repo_dir)
                $bins = ($bins | append { name: $bname, path: $brel })
            }
        }
    }
    let explicit_bins = ($doc.bin? | default [])
    if ($explicit_bins | describe | str starts-with "table") or ($explicit_bins | describe | str starts-with "list") {
        for eb in $explicit_bins {
            let bname = ($eb.name? | default "" | into string)
            let bpath_raw = ($eb.path? | default "" | into string)
            if ($bname | is-not-empty) {
                let brel = if ($bpath_raw | is-not-empty) {
                    if $rel_path == "." { $bpath_raw } else { $"($rel_path)/($bpath_raw)" }
                } else {
                    if $rel_path == "." { $"src/bin/($bname).rs" } else { $"($rel_path)/src/bin/($bname).rs" }
                }
                let already = ($bins | any {|b| $b.name == $bname })
                if not $already {
                    $bins = ($bins | append { name: $bname, path: $brel })
                }
            }
        }
    }

    mut integration_tests = []
    let tests_dir = ($crate_dir | path join "tests")
    if ($tests_dir | path exists) {
        let tfiles = (try { ls $tests_dir | where type == file | get name } catch { [] })
        for tf in $tfiles {
            if ($tf | str ends-with ".rs") {
                let tname = ($tf | path parse | get stem)
                let trel = ($tf | path relative-to $repo_dir)
                $integration_tests = ($integration_tests | append { name: $tname, path: $trel })
            }
        }
    }

    {
        name: $crate_name
        path: $rel_path
        edition: $edition
        has_lib: $has_lib
        bins: ($bins | sort-by name)
        integration_tests: ($integration_tests | sort-by name)
    }
}

def inspect-cairn [repo_dir: string]: nothing -> record {
    let cairn_dir = ($repo_dir | path join ".cairn")
    let present = ($cairn_dir | path exists)
    if not $present {
        return {
            present: false
            has_claim_units: false
            active_changes: []
        }
    }
    let has_claim_units = ($cairn_dir | path join "claim-units.ncl" | path exists)
    let changes_dir = ($cairn_dir | path join "changes")
    let active_changes = if ($changes_dir | path exists) {
        try {
            ls $changes_dir
            | where type == dir
            | get name
            | each {|p| $p | path basename }
            | sort
        } catch {
            []
        }
    } else {
        []
    }
    {
        present: true
        has_claim_units: $has_claim_units
        active_changes: $active_changes
    }
}

def inspect-workflows [repo_dir: string]: nothing -> record {
    let wf_dir = ($repo_dir | path join "workflows")
    let present = ($wf_dir | path exists)
    if not $present {
        return {
            present: false
            ncl_files: []
        }
    }
    let ncl_files = (try {
        ls $wf_dir
        | where type == file
        | get name
        | where {|p| $p | str ends-with ".ncl" }
        | each {|p| $p | path relative-to $repo_dir }
        | sort
    } catch {
        []
    })
    {
        present: true
        ncl_files: $ncl_files
    }
}

def build-repo-plan [repo_dir_raw: string]: nothing -> record {
    let repo_dir = ($repo_dir_raw | path expand)
    if not ($repo_dir | path exists) {
        error make { msg: $"repository directory does not exist: ($repo_dir)" }
    }
    let root_cargo = ($repo_dir | path join "Cargo.toml")
    if not ($root_cargo | path exists) {
        error make { msg: $"Cargo.toml not found in ($repo_dir); auto-plan requires a Rust repository" }
    }

    let root_toml = (open $root_cargo)
    let repo = (infer-repo-name $repo_dir $root_toml)
    let ws = ($root_toml.workspace? | default null)
    let has_workspace = ($ws != null)
    let ws_edition = ($root_toml.workspace?.package?.edition? | default ($root_toml.package?.edition? | default "2024") | into string)

    mut member_paths = []
    if $has_workspace {
        let raw_members = ($root_toml.workspace?.members? | default [])
        let excludes = ($root_toml.workspace?.exclude? | default [])
        $member_paths = (expand-member-patterns $repo_dir $raw_members $excludes)
        if (($root_toml.package? | default null) != null) and (not ("." in $member_paths)) {
            $member_paths = (["."] | append $member_paths)
        }
    } else {
        $member_paths = ["."]
    }

    if ($member_paths | is-empty) {
        error make { msg: $"no Cargo crates discovered in ($repo_dir)" }
    }

    let members = ($member_paths | each {|mp| inspect-crate $repo_dir $mp $ws_edition })
    let repo_kind = if $has_workspace { "workspace" } else { "single_crate" }

    mut flat_bins = []
    mut flat_tests = []
    for m in $members {
        for b in $m.bins {
            $flat_bins = ($flat_bins | append { crate: $m.name, name: $b.name, path: $b.path })
        }
        for t in $m.integration_tests {
            $flat_tests = ($flat_tests | append { crate: $m.name, name: $t.name, path: $t.path })
        }
    }

    let cairn = (inspect-cairn $repo_dir)
    let workflows = (inspect-workflows $repo_dir)

    mut claim_units = []
    if $has_workspace {
        for m in $members {
            let unit_path = if $m.path == "." { "src" } else { $m.path }
            $claim_units = ($claim_units | append $"($repo) ($unit_path)")
        }
    } else {
        if ($repo_dir | path join "src" | path exists) {
            $claim_units = ($claim_units | append $"($repo) src")
        }
        if ($repo_dir | path join "tests" | path exists) {
            $claim_units = ($claim_units | append $"($repo) tests")
        }
        $claim_units = ($claim_units | append $"($repo) Cargo.toml")
    }
    if ($repo_dir | path join "scripts" | path exists) {
        $claim_units = ($claim_units | append $"($repo) scripts")
    }
    if $workflows.present {
        $claim_units = ($claim_units | append $"($repo) workflows")
    }
    let claim_units = ($claim_units | uniq | sort)

    let base_stages = [
        {
            id: "fmt"
            kind: "format"
            crate: null
            command: "cargo fmt --all --check"
            timeout_secs: 60
        }
        {
            id: "clippy"
            kind: "lint"
            crate: null
            command: "cargo clippy --workspace --lib --bins -- -D warnings"
            timeout_secs: 180
        }
    ]
    let test_stages = ($members | each {|m|
        {
            id: $"test-(sanitize-slug $m.name)"
            kind: "test"
            crate: $m.name
            command: $"cargo test -p ($m.name)"
            timeout_secs: 180
        }
    })
    let stages = ($base_stages | append $test_stages)

    let canonical_payload = {
        schema: "kiln2.auto-plan.v1"
        repo: $repo
        repo_kind: $repo_kind
        workspace_members: $members
        binaries: $flat_bins
        tests: $flat_tests
        cairn: $cairn
        workflows: $workflows
        claim_units: $claim_units
        verification_stages: $stages
        nix_invocations: $NIX_INVOCATIONS
        github_pr_used: $GITHUB_PR_USED
    }
    let plan_digest = (b3-digest-text ($canonical_payload | to json --raw))

    $canonical_payload | merge {
        ok: true
        plan_digest: $plan_digest
        non_claims: $AUTO_PLAN_NON_CLAIMS
    }
}

def ncl-escape [s: string]: nothing -> string {
    $s | str replace --all '\\' '\\\\' | str replace --all '"' '\"'
}

def render-lattice-dag [plan: record]: nothing -> record<ncl: string, node_count: int, edge_count: int> {
    let wf_name = $"auto-plan-(sanitize-slug ($plan.repo | str replace '/' '-'))"
    let test_stages = ($plan.verification_stages | where kind == "test")
    let test_count = ($test_stages | length)
    let merge_id = 100

    mut node_lines = [
        '    root_shell_node 1 "cargo-fmt" 0 120,'
        '    shell_node 2 "cargo-clippy" 260 120,'
    ]
    mut edge_lines = [
        '    { source = 11, target = 20 },'
    ]
    mut cfg_lines = [
        '    shell_cfg_env 1 60 zero_nix_env "cargo fmt --all --check",'
        '    shell_cfg_env 2 180 zero_nix_env "cargo clippy --workspace --lib --bins -- -D warnings",'
    ]
    mut merge_input_labels = []

    for idx in 0..<$test_count {
        let st = ($test_stages | get $idx)
        let nid = 10 + $idx
        let py = 40 + ($idx * 90)
        let label = (ncl-escape $st.id)
        let cmd = (ncl-escape $st.command)
        $node_lines = ($node_lines | append $'    shell_node ($nid) "($label)" 540 ($py),')
        $edge_lines = ($edge_lines | append $'    { source = 21, target = ($nid * 10) },')
        $edge_lines = ($edge_lines | append $'    { source = ($nid * 10 + 1), target = ($merge_id * 10 + $idx) },')
        $cfg_lines = ($cfg_lines | append $'    shell_cfg_env ($nid) ($st.timeout_secs) zero_nix_env "($cmd)",')
        $merge_input_labels = ($merge_input_labels | append $'"($label)"')
    }

    let merge_inputs_ncl = ($merge_input_labels | str join ", ")
    $node_lines = ($node_lines | append $'    merge_node ($merge_id) "merge-verify-all" 840 120 [($merge_inputs_ncl)],')
    $cfg_lines = ($cfg_lines | append $'    merge_cfg ($merge_id) "all" [($merge_inputs_ncl)],')

    let nodes_block = ($node_lines | str join "\n")
    let edges_block = ($edge_lines | str join "\n")
    let cfgs_block = ($cfg_lines | str join "\n")
    let repo_esc = (ncl-escape $plan.repo)
    let digest_esc = (ncl-escape $plan.plan_digest)

    let ncl = [
        $"# Auto-generated typed Lattice verification DAG for ($plan.repo)"
        $"# Plan digest: ($plan.plan_digest)"
        "# Zero Nix invocations, zero Python/POSIX glue, self-contained Lattice Workflow contract."
        "let Port = {"
        "  id | Number,"
        "  label | String,"
        "  type_tag | String,"
        "} in"
        "let Node = {"
        "  id | Number,"
        "  label | String,"
        "  x | Number,"
        "  y | Number,"
        "  input_ports | Array Port,"
        "  output_ports | Array Port,"
        "} in"
        "let Edge = {"
        "  source | Number,"
        "  target | Number,"
        "} in"
        "let EnvVar = {"
        "  key | String,"
        "  value | String,"
        "} in"
        "let SecretEnvVar = {"
        "  name | String,"
        "  provider | String,"
        "  key | String,"
        "  field | Array String,"
        "} in"
        "let ConditionBranch = {"
        "  label | String,"
        "  predicate | String,"
        "} in"
        "let NodeConfig = {"
        "  node_id | Number,"
        "  kind | String,"
        "  command | String,"
        "  cwd | Array String,"
        "  env | Array EnvVar,"
        "  secret_env | Array SecretEnvVar,"
        "  http_method | String,"
        "  url | String,"
        "  headers | Array EnvVar,"
        "  body | Array String,"
        "  file_operation | String,"
        "  file_path | String,"
        "  file_content | Array String,"
        "  overwrite | Bool,"
        "  allowed_roots | Array String,"
        "  timeout_secs | Number,"
        "  pipe_stdin | Bool,"
        "  condition_branches | Array ConditionBranch | default = [],"
        "  merge_policy | String | default = \"\","
        "  merge_required_inputs | Array String | default = [],"
        "} in"
        "let Meta = {"
        "  name | String,"
        "  description | String,"
        "  created | String,"
        "  modified | String,"
        "} in"
        "let Workflow = {"
        "  meta | Meta,"
        "  nodes | Array Node,"
        "  edges | Array Edge,"
        "  configs | Array NodeConfig,"
        "} in"
        "let zero_nix_env = ["
        "  { key = \"NIX_INVOCATIONS_ALLOWED\", value = \"0\" },"
        "] in"
        "let root_shell_node = fun nid node_label px py => {"
        "  id = nid,"
        "  label = node_label,"
        "  x = px,"
        "  y = py,"
        "  input_ports = [],"
        "  output_ports = ["
        "    { id = nid * 10 + 1, label = \"stdout\", type_tag = \"string\" },"
        "    { id = nid * 10 + 2, label = \"stderr\", type_tag = \"string\" },"
        "    { id = nid * 10 + 3, label = \"exit\", type_tag = \"exitcode\" },"
        "  ],"
        "} in"
        "let shell_node = fun nid node_label px py => {"
        "  id = nid,"
        "  label = node_label,"
        "  x = px,"
        "  y = py,"
        "  input_ports = ["
        "    { id = nid * 10, label = \"stdin\", type_tag = \"string\" },"
        "  ],"
        "  output_ports = ["
        "    { id = nid * 10 + 1, label = \"stdout\", type_tag = \"string\" },"
        "    { id = nid * 10 + 2, label = \"stderr\", type_tag = \"string\" },"
        "    { id = nid * 10 + 3, label = \"exit\", type_tag = \"exitcode\" },"
        "  ],"
        "} in"
        "let merge_node = fun nid node_label px py input_labels =>"
        "  let count = std.array.length input_labels in"
        "  {"
        "    id = nid,"
        "    label = node_label,"
        "    x = px,"
        "    y = py,"
        "    input_ports = std.array.generate"
        "      (fun idx => {"
        "        id = nid * 10 + idx,"
        "        label = std.array.at idx input_labels,"
        "        type_tag = \"string\","
        "      })"
        "      count,"
        "    output_ports = ["
        "      { id = nid * 10 + count + 1, label = \"merged\", type_tag = \"string\" },"
        "    ],"
        "  } in"
        "let shell_cfg_env = fun nid timeout env_vars cmd => {"
        "  node_id = nid,"
        "  kind = \"shell\","
        "  command = cmd,"
        "  cwd = [],"
        "  env = env_vars,"
        "  secret_env = [],"
        "  http_method = \"\","
        "  url = \"\","
        "  headers = [],"
        "  body = [],"
        "  file_operation = \"\","
        "  file_path = \"\","
        "  file_content = [],"
        "  overwrite = false,"
        "  allowed_roots = [],"
        "  timeout_secs = timeout,"
        "  pipe_stdin = false,"
        "  condition_branches = [],"
        "  merge_policy = \"\","
        "  merge_required_inputs = [],"
        "} in"
        "let merge_cfg = fun nid policy required_inputs => {"
        "  node_id = nid,"
        "  kind = \"merge\","
        "  command = \"\","
        "  cwd = [],"
        "  env = [],"
        "  secret_env = [],"
        "  http_method = \"\","
        "  url = \"\","
        "  headers = [],"
        "  body = [],"
        "  file_operation = \"\","
        "  file_path = \"\","
        "  file_content = [],"
        "  overwrite = false,"
        "  allowed_roots = [],"
        "  timeout_secs = 0,"
        "  pipe_stdin = false,"
        "  condition_branches = [],"
        "  merge_policy = policy,"
        "  merge_required_inputs = required_inputs,"
        "} in"
        "{"
        "  meta = {"
        $'    name = "($wf_name)",'
        $'    description = "Zero-config auto-planned Rust verification DAG for ($repo_esc) [plan_digest=($digest_esc), nix_invocations=0].",'
        "    created = \"2027-01-01T00:00:00Z\","
        "    modified = \"2027-01-01T00:00:00Z\","
        "  },"
        "  nodes = ["
        $nodes_block
        "  ],"
        "  edges = ["
        $edges_block
        "  ],"
        "  configs = ["
        $cfgs_block
        "  ],"
        "} | Workflow"
    ] | str join "\n"

    {
        ncl: $ncl
        node_count: ($test_count + 3)
        edge_count: (1 + ($test_count * 2))
    }
}

# Inspect a Rust repository and synthesize narrow claim units, verification stages, and BLAKE3 plan digest.
def "main plan" [
    repo_dir: string # Path to the target Rust repository
    --json           # Emit structured kiln2.auto-plan.v1 JSON
] {
    let plan = (build-repo-plan $repo_dir)
    if $json {
        print ($plan | to json --indent 2)
    } else {
        print $"Auto-Plan: ($plan.repo) [($plan.repo_kind)]"
        print $"  Plan Digest : ($plan.plan_digest)"
        print $"  Members     : ($plan.workspace_members | length)"
        for m in $plan.workspace_members {
            print $"    - ($m.name) [($m.path)] lib=($m.has_lib) bins=($m.bins | length) tests=($m.integration_tests | length)"
        }
        print $"  Claim Units : ($plan.claim_units | length)"
        for cu in $plan.claim_units {
            print $"    - ($cu)"
        }
        print $"  Stages      : ($plan.verification_stages | length)"
        for st in $plan.verification_stages {
            print $"    - [($st.id)] ($st.command)"
        }
        print $"  Cairn       : present=($plan.cairn.present) claim_units=($plan.cairn.has_claim_units) active_changes=($plan.cairn.active_changes | length)"
        print $"  Workflows   : present=($plan.workflows.present) ncl_files=($plan.workflows.ncl_files | length)"
        print $"  Invariants  : nix_invocations=($plan.nix_invocations) github_pr_used=($plan.github_pr_used)"
    }
}

# Generate a self-contained typed Lattice Nickel verification DAG preview without mutating the repo.
def "main emit-lattice" [
    repo_dir: string    # Path to the target Rust repository
    --out: string = ""  # Optional output file path (repo is never mutated unless --out is passed)
    --json              # Emit structured kiln2.auto-plan-lattice.v1 JSON
] {
    let plan = (build-repo-plan $repo_dir)
    let rendered = (render-lattice-dag $plan)
    let dag_digest = (b3-digest-text $rendered.ncl)
    let out_trimmed = ($out | str trim)
    let wrote_path = if ($out_trimmed | is-not-empty) {
        let out_expanded = ($out_trimmed | path expand)
        $rendered.ncl | save --force $out_expanded
        $out_expanded
    } else {
        null
    }

    if $json {
        print ({
            schema: "kiln2.auto-plan-lattice.v1"
            ok: true
            repo: $plan.repo
            plan_digest: $plan.plan_digest
            dag_digest: $dag_digest
            node_count: $rendered.node_count
            edge_count: $rendered.edge_count
            wrote_path: $wrote_path
            nix_invocations: $NIX_INVOCATIONS
            github_pr_used: $GITHUB_PR_USED
            lattice_ncl: $rendered.ncl
            non_claims: $AUTO_PLAN_NON_CLAIMS
        } | to json --indent 2)
    } else {
        print $rendered.ncl
    }
}

# Zero-Config Rust Repository Auto-Plan & Typed Lattice DAG Emitter.
def main [] {
    print "Usage: nu scripts/kiln2_auto_plan.nu <plan|emit-lattice> <repo_dir> [options]"
    print "  plan         <repo_dir> [--json]"
    print "  emit-lattice <repo_dir> [--out <path>] [--json]"
}
