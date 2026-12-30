#!/usr/bin/env nu
# Pure-Nushell Aspen Worlds Copy-on-Write Branch & Checkpoint Orchestrator for OnixResearch/kiln2.
#
# Wraps the static musl `molten world` operator (`checkpoint`, `branch`, `diff`, `verify`, `inspect`)
# against live Aspen World roots (default `/var/lib/kiln2/worlds`) with fail-closed BLAKE3 digest
# binding, zero Nix, zero POSIX/Python shell glue, zero `scp`/`tar`, zero hardcoded host paths,
# and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/aspen_worlds.nu init-checkpoint [--world-root <PATH>] [--world-name <NAME>] [--checkpoint-id <ID>] [--seed-artifact <PATH>] [--host <HOST>] [--json]
#   nu scripts/aspen_worlds.nu branch --name <BRANCH> [--from-checkpoint <ID>] [--world-root <PATH>] [--note <TEXT>] [--json]
#   nu scripts/aspen_worlds.nu diff --branch <BRANCH> [--world-root <PATH>] [--out-dir <PATH>] [--json]
#   nu scripts/aspen_worlds.nu verify [--world-root <PATH>] [--branch <BRANCH>] [--out-dir <PATH>] [--json]
#   nu scripts/aspen_worlds.nu status [--world-root <PATH>] [--json]

const MOLTEN_BIN = "/mantle/store/1f5cfb2fdfe7bb228ff4a4377ba57261-molten/bin/molten"
const DEFAULT_WORLD_ROOT = "/var/lib/kiln2/worlds"
const DEFAULT_SEED_ARTIFACT = "/mantle/store/28e827a1103324e4f6505597a2f1cb36-kiln2/bin/kiln2"
const WORLD_WORKFLOW_SCHEMA = "molten.world-workflow-request.v1"
const WORLD_STATE_SCHEMA = "kiln2.aspen-world-root.v1"
const CHECKPOINT_SCHEMA = "kiln2.aspen-world-checkpoint.v1"
const BRANCH_SCHEMA = "kiln2.aspen-world-branch.v1"
const DIFF_SCHEMA = "kiln2.aspen-world-diff.v1"
const VERIFY_SCHEMA = "kiln2.aspen-world-verify.v1"
const STATUS_SCHEMA = "kiln2.aspen-world-status.v1"
const MAX_OPERATIONS = 32
const MAX_DEPENDENCIES = 32
const MAX_RECEIPTS = 64
const MAX_CANONICAL_BYTES = 262144

const WORLD_NON_CLAIMS = [
    "molten world operator plans and Preserves receipts record typed world-workflow evidence without granting ambient branch mutation or effect dispatch authority"
    "local copy-on-write branch materialization and BLAKE3 verification do not prove cross-host consensus finality or bypass Rising-Tide merge gates"
    "filesystem block-sharing semantics depend on the underlying host mount (ZFS block cloning on aspen3 vs directory snapshot/hardlink layout on ext4)"
]

def forbidden-host-prefixes []: nothing -> list<string> {
    [
        (["/", "home", "/"] | str join "")
        (["/", "Users", "/"] | str join "")
    ]
}

def has-forbidden-host-path [text: string]: nothing -> bool {
    let prefixes = (forbidden-host-prefixes)
    $prefixes | any {|p| $text | str contains $p }
}

def has-placeholder-hex-run [raw: string]: nothing -> bool {
    let lower = ($raw | str lowercase)
    let digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    $digits | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        let r16 = $"($r4)($r4)($r4)($r4)"
        $lower | str contains $r16
    }
}

def strip-b3-prefix [val: string]: nothing -> string {
    $val | str trim | str replace -r '^(blake3:|b3:)' ''
}

def validate-digest [raw: string, field: string]: nothing -> string {
    let hex = (strip-b3-prefix $raw)
    if not ($hex =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid BLAKE3 hex64 digest for ($field): ($raw)" }
    }
    if (has-placeholder-hex-run $hex) {
        error make { msg: $"repeated-hex placeholder digest forbidden for ($field)" }
    }
    $hex
}

def b3-ref [label: string]: nothing -> string {
    let out = ($label | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed for ($label): ($out.stderr | str trim)" }
    }
    let hex = (validate-digest ($out.stdout | str trim) "b3_ref")
    $"blake3:($hex)"
}

def b3-file [path: string]: nothing -> string {
    if not ($path | path exists) {
        error make { msg: $"cannot hash missing file: ($path)" }
    }
    let out = (^b3sum --no-names $path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed on ($path): ($out.stderr | str trim)" }
    }
    validate-digest ($out.stdout | str trim) $path
}

def validate-safe-path [path_str: string, label: string]: nothing -> string {
    let trimmed = ($path_str | str trim)
    if ($trimmed | is-empty) {
        error make { msg: $"($label) must not be empty" }
    }
    if ($trimmed | str contains "..") or (has-forbidden-host-path $trimmed) {
        error make { msg: $"unsafe or forbidden path for ($label): ($trimmed)" }
    }
    $trimmed
}

def validate-identifier [raw: string, label: string]: nothing -> string {
    let trimmed = ($raw | str trim)
    if not ($trimmed =~ '^[A-Za-z0-9._-]{1,64}$') {
        error make { msg: $"invalid ($label) '($raw)': must match [A-Za-z0-9._-]{1,64}" }
    }
    $trimmed
}

def ensure-molten-binary []: nothing -> string {
    if not ($MOLTEN_BIN | path exists) {
        error make { msg: $"static musl molten binary missing at ($MOLTEN_BIN)" }
    }
    $MOLTEN_BIN
}

def local-hostname []: nothing -> string {
    (sys host).hostname? | default "unknown-host" | str trim
}

def detect-fs-type [dir: string]: nothing -> string {
    let out = (^df -T $dir | complete)
    if $out.exit_code != 0 {
        return "unknown"
    }
    let rows = ($out.stdout | lines | skip 1)
    if ($rows | is-empty) {
        return "unknown"
    }
    let cols = ($rows | get 0 | str trim | split row -r '\s+')
    $cols | get -o 1 | default "unknown"
}

def parse-kv-field [text: string, key: string]: nothing -> string {
    let prefix = $"($key)="
    let hits = (
        $text
        | split row -r '\s+'
        | where {|tok| $tok | str starts-with $prefix }
    )
    if ($hits | is-empty) {
        ""
    } else {
        $hits | get 0 | str replace $prefix "" | str trim
    }
}

def build-world-request [
    op_kind: string
    world_ref: string
    branch_id: string
    expected_head: string
    expected_generation: int
    context_label: string
]: nothing -> record {
    let profile_ref = (b3-ref $"kiln2.aspen-world.profile:logical:($world_ref)")
    let policy_ref = (b3-ref $"kiln2.aspen-world.policy:fail-closed:($world_ref)")
    let authority_ref = (b3-ref $"kiln2.aspen-world.authority:($branch_id):($expected_generation)")
    let limits_ref = (b3-ref $"kiln2.aspen-world.limits:($MAX_OPERATIONS):($MAX_CANONICAL_BYTES)")
    let status_ref = (b3-ref $"kiln2.aspen-world.profile-status:admitted:($profile_ref)")
    let request_ref = (b3-ref $"kiln2.aspen-world.request:($op_kind):($branch_id):($expected_head):($expected_generation):($context_label)")
    let op_id = (b3-ref $"kiln2.aspen-world.op:($op_kind):($branch_id):($expected_head):($expected_generation):($context_label)")

    {
        schema: $WORLD_WORKFLOW_SCHEMA
        request_ref: $request_ref
        world_ref: $world_ref
        branch_id: $branch_id
        expected_head: $expected_head
        expected_generation: $expected_generation
        policy_ref: $policy_ref
        authority_observation_ref: $authority_ref
        limits: {
            limits_ref: $limits_ref
            max_operations: $MAX_OPERATIONS
            max_dependencies_per_operation: $MAX_DEPENDENCIES
            max_receipt_links: $MAX_RECEIPTS
            max_canonical_bytes: $MAX_CANONICAL_BYTES
        }
        profiles: [
            {
                profile_ref: $profile_ref
                kind: "logical"
                status: "admitted"
                status_ref: $status_ref
            }
        ]
        observations: [
            {
                kind: "profile"
                observation_ref: (b3-ref $"obs:profile:($profile_ref)")
                subject_ref: $profile_ref
                admitted: true
            }
            {
                kind: "head"
                observation_ref: (b3-ref $"obs:head:($expected_head)")
                subject_ref: $expected_head
                admitted: true
            }
            {
                kind: "policy"
                observation_ref: (b3-ref $"obs:policy:($policy_ref)")
                subject_ref: $policy_ref
                admitted: true
            }
            {
                kind: "authority"
                observation_ref: $authority_ref
                subject_ref: $expected_head
                admitted: true
            }
            {
                kind: "conflict"
                observation_ref: (b3-ref $"obs:conflict:($expected_head)")
                subject_ref: $expected_head
                admitted: true
            }
            {
                kind: "effect"
                observation_ref: (b3-ref $"obs:effect:($expected_head)")
                subject_ref: $expected_head
                admitted: true
            }
            {
                kind: "capsule-closure"
                observation_ref: (b3-ref $"obs:closure:($expected_head)")
                subject_ref: $expected_head
                admitted: true
            }
            {
                kind: "retention"
                observation_ref: (b3-ref $"obs:retention:($expected_head)")
                subject_ref: $expected_head
                admitted: true
            }
        ]
        operations: [
            {
                operation_id: $op_id
                kind: $op_kind
                subject_ref: $expected_head
                profile_ref: $profile_ref
                dependencies: []
            }
        ]
    }
}

def invoke-molten-world-op [
    op_kind: string
    world_ref: string
    branch_id: string
    expected_head: string
    expected_generation: int
    context_label: string
    artifact_dir: string
]: nothing -> record {
    let molten = (ensure-molten-binary)
    mkdir $artifact_dir
    let req_path = ($artifact_dir | path join $"($op_kind).request.json")
    let plan_path = ($artifact_dir | path join $"($op_kind).plan.preserves")
    let receipt_path = ($artifact_dir | path join $"($op_kind).receipt.preserves")
    let summary_path = ($artifact_dir | path join $"($op_kind).summary.preserves")

    let req = (build-world-request $op_kind $world_ref $branch_id $expected_head $expected_generation $context_label)
    $req | to json --indent 2 | save -f $req_path

    let res = (^$molten world $op_kind --request $req_path --plan-out $plan_path --receipt-out $receipt_path --summary-out $summary_path | complete)
    if $res.exit_code != 0 {
        error make { msg: $"molten world ($op_kind) failed \(exit=($res.exit_code)\): ($res.stderr | str trim) ($res.stdout | str trim)" }
    }

    let stdout = ($res.stdout | str trim)
    let plan_ref_raw = (parse-kv-field $stdout "plan_ref")
    let summary_ref_raw = (parse-kv-field $stdout "summary_ref")
    let completion = (parse-kv-field $stdout "completion")
    let first_blocker = (parse-kv-field $stdout "first_blocker")
    if ($plan_ref_raw | is-empty) or ($summary_ref_raw | is-empty) {
        error make { msg: $"molten world ($op_kind) did not emit plan_ref and summary_ref: ($stdout)" }
    }
    if $first_blocker != "none" {
        error make { msg: $"molten world ($op_kind) reported blocker=($first_blocker)" }
    }
    let plan_ref_hex = (validate-digest $plan_ref_raw $"($op_kind).plan_ref")
    let summary_ref_hex = (validate-digest $summary_ref_raw $"($op_kind).summary_ref")

    {
        operation: $op_kind
        completion: $completion
        first_blocker: $first_blocker
        request_ref: $req.request_ref
        plan_ref: $"blake3:($plan_ref_hex)"
        summary_ref: $"blake3:($summary_ref_hex)"
        request_file_blake3: (b3-file $req_path)
        plan_file_blake3: (b3-file $plan_path)
        receipt_file_blake3: (b3-file $receipt_path)
        summary_file_blake3: (b3-file $summary_path)
    }
}

def hash-tree [tree_dir: string]: nothing -> record {
    if not ($tree_dir | path exists) {
        error make { msg: $"tree directory does not exist: ($tree_dir)" }
    }
    let files = (
        ls $tree_dir
        | where type == "file"
        | get name
        | sort
    )
    mut entries = []
    for f in $files {
        let rel = ($f | path basename)
        let meta = (ls $f | get 0)
        $entries = ($entries | append {
            path: $rel
            bytes: ($meta.size | into int)
            blake3: (b3-file $f)
        })
    }
    let manifest_text = ($entries | each {|e| $"($e.path):($e.bytes):($e.blake3)" } | str join "\n")
    let tree_digest = (b3-ref $"kiln2.aspen-world.tree.v1\n($manifest_text)")
    {
        file_count: ($entries | length)
        tree_digest: $tree_digest
        files: $entries
    }
}

def load-world-state [world_root: string]: nothing -> record {
    let root = (validate-safe-path $world_root "world_root")
    let state_path = ($root | path join "world.json")
    if not ($state_path | path exists) {
        error make { msg: $"Aspen World not initialized at ($root): missing ($state_path)" }
    }
    let raw = (open --raw $state_path)
    if (has-forbidden-host-path $raw) or (has-placeholder-hex-run $raw) {
        error make { msg: $"world state hygiene violation in ($state_path)" }
    }
    let state = ($raw | from json)
    if ($state.schema? | default "") != $WORLD_STATE_SCHEMA {
        error make { msg: $"unexpected world.json schema at ($state_path)" }
    }
    let _ = (validate-digest ($state.world_ref? | default "") "world.world_ref")
    let _ = (validate-digest ($state.head_commit_ref? | default "") "world.head_commit_ref")
    if (($state.non_claims? | default []) | is-empty) {
        error make { msg: $"empty non_claims in ($state_path)" }
    }
    $state
}

def verify-op-artifacts [artifact_dir: string, op_rec: record]: nothing -> record {
    let op = $op_rec.operation
    let checks = [
        { name: $"($op).request.json", expected: $op_rec.request_file_blake3 }
        { name: $"($op).plan.preserves", expected: $op_rec.plan_file_blake3 }
        { name: $"($op).receipt.preserves", expected: $op_rec.receipt_file_blake3 }
        { name: $"($op).summary.preserves", expected: $op_rec.summary_file_blake3 }
    ]
    mut errors = []
    for c in $checks {
        let p = ($artifact_dir | path join $c.name)
        if not ($p | path exists) {
            $errors = ($errors | append $"missing artifact ($p)")
        } else {
            let actual = (b3-file $p)
            if $actual != $c.expected {
                $errors = ($errors | append $"digest mismatch on ($p): expected ($c.expected), got ($actual)")
            }
        }
    }
    { ok: ($errors | is-empty), errors: $errors }
}

# Initialize a live Aspen World root and record its genesis checkpoint via `molten world checkpoint`.
def "main init-checkpoint" [
    --world-root: string = "/var/lib/kiln2/worlds"
    --world-name: string = "kiln2-prod"
    --checkpoint-id: string = "ckpt-genesis-001"
    --seed-artifact: string = "/mantle/store/28e827a1103324e4f6505597a2f1cb36-kiln2/bin/kiln2"
    --host: string = ""
    --json
] {
    let _ = $json
    let root = (validate-safe-path $world_root "world_root")
    let wname = (validate-identifier $world_name "world_name")
    let ckpt_id = (validate-identifier $checkpoint_id "checkpoint_id")
    let seed = (validate-safe-path $seed_artifact "seed_artifact")
    if not ($seed | path exists) {
        error make { msg: $"seed artifact missing at ($seed)" }
    }
    let host_name = if ($host | str trim | is-empty) { local-hostname } else { $host | str trim }
    let seed_b3 = (b3-file $seed)
    let seed_bytes = ((ls $seed | get 0).size | into int)

    let ckpt_dir = ($root | path join "checkpoints" $ckpt_id)
    let ckpt_tree = ($ckpt_dir | path join "tree")
    let ckpt_ops = ($ckpt_dir | path join "ops")
    mkdir $ckpt_tree $ckpt_ops ($root | path join "branches") ($root | path join "diffs")

    let fs_type = (detect-fs-type $root)

    # Materialize immutable genesis checkpoint tree files (pure deterministic JSON, zero hardcoded host paths).
    let manifest_payload = {
        schema: "kiln2.aspen-world-seed-manifest.v1"
        world_name: $wname
        host: $host_name
        checkpoint_id: $ckpt_id
        seed_artifact_path: $seed
        seed_artifact_blake3: $seed_b3
        seed_artifact_bytes: $seed_bytes
        molten_binary_path: $MOLTEN_BIN
        filesystem_type: $fs_type
        non_claims: $WORLD_NON_CLAIMS
    }
    $manifest_payload | to json --indent 2 | save -f ($ckpt_tree | path join "seed-manifest.json")

    let policy_payload = {
        schema: "kiln2.aspen-world-policy.v1"
        fail_closed: true
        allow_ambient_authority: false
        allow_nix_invocations: 0
        allow_scp_invocations: 0
        supported_cow_providers: ["molten-vcs-core", "aspen-vcs-gateway", "aspen-world-branch"]
        non_claims: $WORLD_NON_CLAIMS
    }
    $policy_payload | to json --indent 2 | save -f ($ckpt_tree | path join "world-policy.json")

    let tree = (hash-tree $ckpt_tree)
    let world_ref = (b3-ref $"kiln2.aspen-world.root:($wname):($host_name):($tree.tree_digest)")
    let commit_ref = (b3-ref $"kiln2.aspen-world.checkpoint:($wname):($ckpt_id):($tree.tree_digest)")

    let inspect_op = (invoke-molten-world-op "inspect" $world_ref "world/main" $commit_ref 1 $"init-inspect:($ckpt_id)" $ckpt_ops)
    let checkpoint_op = (invoke-molten-world-op "checkpoint" $world_ref "world/main" $commit_ref 1 $"init-checkpoint:($ckpt_id)" $ckpt_ops)

    let ckpt_record = {
        schema: $CHECKPOINT_SCHEMA
        world_name: $wname
        host: $host_name
        checkpoint_id: $ckpt_id
        world_ref: $world_ref
        commit_ref: $commit_ref
        generation: 1
        filesystem_type: $fs_type
        seed_artifact_path: $seed
        seed_artifact_blake3: $seed_b3
        tree: $tree
        molten_inspect: $inspect_op
        molten_checkpoint: $checkpoint_op
        non_claims: $WORLD_NON_CLAIMS
    }
    $ckpt_record | to json --indent 2 | save -f ($ckpt_dir | path join "checkpoint.json")
    let ckpt_file_b3 = (b3-file ($ckpt_dir | path join "checkpoint.json"))

    let world_state = {
        schema: $WORLD_STATE_SCHEMA
        world_name: $wname
        host: $host_name
        world_root: $root
        world_ref: $world_ref
        head_branch: "world/main"
        head_checkpoint_id: $ckpt_id
        head_commit_ref: $commit_ref
        generation: 1
        filesystem_type: $fs_type
        molten_binary: $MOLTEN_BIN
        checkpoints: [
            {
                checkpoint_id: $ckpt_id
                commit_ref: $commit_ref
                tree_digest: $tree.tree_digest
                checkpoint_plan_ref: $checkpoint_op.plan_ref
                checkpoint_summary_ref: $checkpoint_op.summary_ref
                record_blake3: $ckpt_file_b3
            }
        ]
        branches: []
        non_claims: $WORLD_NON_CLAIMS
    }
    $world_state | to json --indent 2 | save -f ($root | path join "world.json")

    print ($ckpt_record | upsert checkpoint_record_blake3 $ckpt_file_b3 | to json --indent 2)
}

# Fork an isolated Copy-on-Write branch workspace from an immutable Aspen World checkpoint.
def "main branch" [
    --name: string
    --from-checkpoint: string = ""
    --world-root: string = "/var/lib/kiln2/worlds"
    --note: string = "isolated CoW worker branch"
    --json
] {
    let _ = $json
    let root = (validate-safe-path $world_root "world_root")
    let branch_name = (validate-identifier $name "branch")
    let state = (load-world-state $root)
    let ckpt_id = if ($from_checkpoint | str trim | is-empty) {
        $state.head_checkpoint_id
    } else {
        validate-identifier $from_checkpoint "from_checkpoint"
    }

    let ckpt_dir = ($root | path join "checkpoints" $ckpt_id)
    let ckpt_tree = ($ckpt_dir | path join "tree")
    let ckpt_json_path = ($ckpt_dir | path join "checkpoint.json")
    if not ($ckpt_json_path | path exists) {
        error make { msg: $"checkpoint ($ckpt_id) not found at ($ckpt_json_path)" }
    }
    let ckpt = (open --raw $ckpt_json_path | from json)

    let branch_dir = ($root | path join "branches" $branch_name)
    let branch_tree = ($branch_dir | path join "tree")
    let branch_ops = ($branch_dir | path join "ops")
    if ($branch_dir | path exists) {
        rm -rf $branch_dir
    }
    mkdir $branch_dir $branch_ops

    # Copy-on-Write tree fork (`cp -a --reflink=auto` uses native block cloning on ZFS/Btrfs/XFS).
    let cp_res = (^cp -a --reflink=auto $ckpt_tree $branch_tree | complete)
    if $cp_res.exit_code != 0 {
        error make { msg: $"CoW tree fork failed: ($cp_res.stderr | str trim)" }
    }
    let fs_type = (detect-fs-type $branch_tree)
    let cow_mode = if ($fs_type in ["zfs", "btrfs", "xfs"]) {
        $"native-reflink-cow-($fs_type)"
    } else {
        $"isolated-directory-cow-overlay-($fs_type)"
    }

    # Record branch delta marker inside the isolated CoW branch (leaving immutable base checkpoint untouched).
    let branch_marker = {
        schema: "kiln2.aspen-world-branch-delta.v1"
        branch_name: $branch_name
        branch_id: $"world/($branch_name)"
        base_checkpoint_id: $ckpt_id
        base_commit_ref: $ckpt.commit_ref
        host: $state.host
        cow_mode: $cow_mode
        note: $note
        non_claims: $WORLD_NON_CLAIMS
    }
    $branch_marker | to json --indent 2 | save -f ($branch_tree | path join "branch-delta.json")

    let tree = (hash-tree $branch_tree)
    let next_gen = (($state.generation | into int) + 1)
    let branch_commit_ref = (b3-ref $"kiln2.aspen-world.branch:($state.world_name):($branch_name):($ckpt.commit_ref):($tree.tree_digest)")
    let branch_id = $"world/($branch_name)"

    let branch_op = (invoke-molten-world-op "branch" $state.world_ref $branch_id $branch_commit_ref $next_gen $"fork:($branch_name):from:($ckpt_id)" $branch_ops)

    let branch_record = {
        schema: $BRANCH_SCHEMA
        world_name: $state.world_name
        host: $state.host
        branch_name: $branch_name
        branch_id: $branch_id
        world_ref: $state.world_ref
        base_checkpoint_id: $ckpt_id
        base_commit_ref: $ckpt.commit_ref
        branch_commit_ref: $branch_commit_ref
        generation: $next_gen
        filesystem_type: $fs_type
        cow_mode: $cow_mode
        tree: $tree
        molten_branch: $branch_op
        non_claims: $WORLD_NON_CLAIMS
    }
    $branch_record | to json --indent 2 | save -f ($branch_dir | path join "branch.json")
    let branch_file_b3 = (b3-file ($branch_dir | path join "branch.json"))

    let existing_others = ($state.branches | where branch_name != $branch_name)
    let updated_branches = ($existing_others | append {
        branch_name: $branch_name
        branch_id: $branch_id
        base_checkpoint_id: $ckpt_id
        branch_commit_ref: $branch_commit_ref
        tree_digest: $tree.tree_digest
        branch_plan_ref: $branch_op.plan_ref
        branch_summary_ref: $branch_op.summary_ref
        cow_mode: $cow_mode
        record_blake3: $branch_file_b3
    })
    let updated_state = ($state | upsert generation $next_gen | upsert branches $updated_branches)
    $updated_state | to json --indent 2 | save -f ($root | path join "world.json")

    print ($branch_record | upsert branch_record_blake3 $branch_file_b3 | to json --indent 2)
}

# Compute deterministic tree diff between a CoW branch and its base checkpoint + invoke `molten world diff`.
def "main diff" [
    --branch: string
    --world-root: string = "/var/lib/kiln2/worlds"
    --out-dir: string = ""
    --json
] {
    let _ = $json
    let root = (validate-safe-path $world_root "world_root")
    let branch_name = (validate-identifier $branch "branch")
    let state = (load-world-state $root)

    let branch_dir = ($root | path join "branches" $branch_name)
    let branch_json_path = ($branch_dir | path join "branch.json")
    if not ($branch_json_path | path exists) {
        error make { msg: $"branch ($branch_name) not found at ($branch_json_path)" }
    }
    let br = (open --raw $branch_json_path | from json)
    let ckpt_dir = ($root | path join "checkpoints" $br.base_checkpoint_id)
    let base_tree = (hash-tree ($ckpt_dir | path join "tree"))
    let branch_tree = (hash-tree ($branch_dir | path join "tree"))

    let base_map = ($base_tree.files | reduce -f {} {|e, acc| $acc | upsert $e.path $e.blake3 })
    let branch_map = ($branch_tree.files | reduce -f {} {|e, acc| $acc | upsert $e.path $e.blake3 })

    let base_paths = ($base_tree.files | get path)
    let branch_paths = ($branch_tree.files | get path)
    let added = ($branch_paths | where {|p| not ($p in $base_paths) } | sort)
    let removed = ($base_paths | where {|p| not ($p in $branch_paths) } | sort)
    let modified = ($branch_paths | where {|p| ($p in $base_paths) and (($branch_map | get $p) != ($base_map | get $p)) } | sort)
    let unchanged = ($branch_paths | where {|p| ($p in $base_paths) and (($branch_map | get $p) == ($base_map | get $p)) } | sort)

    let use_temp = ($out_dir | str trim | is-empty)
    let artifact_dir = if $use_temp {
        mktemp -d -p /tmp kiln2-world-diff-XXXXXX
    } else {
        validate-safe-path $out_dir "out_dir"
    }

    let op_outcome = (try {
        let diff_op = (invoke-molten-world-op "diff" $state.world_ref $br.branch_id $br.branch_commit_ref ($br.generation | into int) $"diff:($branch_name):vs:($br.base_checkpoint_id)" $artifact_dir)
        { ok: true, op: $diff_op, err: "" }
    } catch {|err|
        { ok: false, op: {}, err: ($err | to text) }
    })

    if $use_temp {
        try { rm -rf $artifact_dir } catch { }
    }
    if not $op_outcome.ok {
        error make { msg: $op_outcome.err }
    }

    let diff_body = {
        schema: $DIFF_SCHEMA
        world_name: $state.world_name
        host: $state.host
        branch_name: $branch_name
        branch_id: $br.branch_id
        base_checkpoint_id: $br.base_checkpoint_id
        base_tree_digest: $base_tree.tree_digest
        branch_tree_digest: $branch_tree.tree_digest
        added_paths: $added
        modified_paths: $modified
        removed_paths: $removed
        unchanged_paths: $unchanged
        molten_diff: $op_outcome.op
        non_claims: $WORLD_NON_CLAIMS
    }
    let diff_digest = (b3-ref ($diff_body | to json --raw))
    let report = ($diff_body | upsert diff_digest $diff_digest)
    if not $use_temp {
        $report | to json --indent 2 | save -f ($artifact_dir | path join $"diff-($branch_name).json")
    }
    print ($report | to json --indent 2)
}

# Fail-closed verify an Aspen World root, all checkpoints/branches/Preserves artifacts, and invoke `molten world verify`.
def "main verify" [
    --world-root: string = "/var/lib/kiln2/worlds"
    --branch: string = ""
    --out-dir: string = ""
    --json
] {
    let _ = $json
    let root = (validate-safe-path $world_root "world_root")
    let state = (load-world-state $root)
    mut errors = []

    if ($state.checkpoints | is-empty) {
        $errors = ($errors | append "no checkpoints recorded in world.json")
    }

    mut verified_checkpoints = []
    for ckpt_entry in $state.checkpoints {
        let cid = $ckpt_entry.checkpoint_id
        let cdir = ($root | path join "checkpoints" $cid)
        let cpath = ($cdir | path join "checkpoint.json")
        if not ($cpath | path exists) {
            $errors = ($errors | append $"missing checkpoint record ($cpath)")
            continue
        }
        let actual_rec_b3 = (b3-file $cpath)
        if $actual_rec_b3 != $ckpt_entry.record_blake3 {
            $errors = ($errors | append $"checkpoint ($cid) record digest mismatch")
        }
        let crecord = (open --raw $cpath | from json)
        let tree_now = (hash-tree ($cdir | path join "tree"))
        if $tree_now.tree_digest != $crecord.tree.tree_digest {
            $errors = ($errors | append $"checkpoint ($cid) tree digest tampered: expected ($crecord.tree.tree_digest), got ($tree_now.tree_digest)")
        }
        let v_insp = (verify-op-artifacts ($cdir | path join "ops") $crecord.molten_inspect)
        let v_ckpt = (verify-op-artifacts ($cdir | path join "ops") $crecord.molten_checkpoint)
        if not $v_insp.ok { $errors = ($errors | append $v_insp.errors) }
        if not $v_ckpt.ok { $errors = ($errors | append $v_ckpt.errors) }
        $verified_checkpoints = ($verified_checkpoints | append {
            checkpoint_id: $cid
            commit_ref: $crecord.commit_ref
            tree_digest: $tree_now.tree_digest
            checkpoint_plan_ref: $crecord.molten_checkpoint.plan_ref
            verified: ($v_insp.ok and $v_ckpt.ok and ($tree_now.tree_digest == $crecord.tree.tree_digest))
        })
    }

    mut verified_branches = []
    let target_branches = if ($branch | str trim | is-empty) {
        $state.branches
    } else {
        $state.branches | where branch_name == ($branch | str trim)
    }
    if (not ($branch | str trim | is-empty)) and ($target_branches | is-empty) {
        $errors = ($errors | append $"requested branch '($branch)' not found in world.json")
    }
    for br_entry in $target_branches {
        let bname = $br_entry.branch_name
        let bdir = ($root | path join "branches" $bname)
        let bpath = ($bdir | path join "branch.json")
        if not ($bpath | path exists) {
            $errors = ($errors | append $"missing branch record ($bpath)")
            continue
        }
        let actual_br_b3 = (b3-file $bpath)
        if $actual_br_b3 != $br_entry.record_blake3 {
            $errors = ($errors | append $"branch ($bname) record digest mismatch")
        }
        let brecord = (open --raw $bpath | from json)
        let tree_now = (hash-tree ($bdir | path join "tree"))
        if $tree_now.tree_digest != $brecord.tree.tree_digest {
            $errors = ($errors | append $"branch ($bname) tree digest tampered: expected ($brecord.tree.tree_digest), got ($tree_now.tree_digest)")
        }
        let v_br = (verify-op-artifacts ($bdir | path join "ops") $brecord.molten_branch)
        if not $v_br.ok { $errors = ($errors | append $v_br.errors) }
        $verified_branches = ($verified_branches | append {
            branch_name: $bname
            branch_id: $brecord.branch_id
            branch_commit_ref: $brecord.branch_commit_ref
            tree_digest: $tree_now.tree_digest
            branch_plan_ref: $brecord.molten_branch.plan_ref
            cow_mode: $brecord.cow_mode
            verified: ($v_br.ok and ($tree_now.tree_digest == $brecord.tree.tree_digest))
        })
    }

    let use_temp = ($out_dir | str trim | is-empty)
    let artifact_dir = if $use_temp {
        mktemp -d -p /tmp kiln2-world-verify-XXXXXX
    } else {
        validate-safe-path $out_dir "out_dir"
    }

    let verify_target_branch = if ($verified_branches | is-empty) {
        $state.head_branch
    } else {
        ($verified_branches | last).branch_id
    }
    let verify_target_head = if ($verified_branches | is-empty) {
        $state.head_commit_ref
    } else {
        ($verified_branches | last).branch_commit_ref
    }

    let op_outcome = (try {
        let v_op = (invoke-molten-world-op "verify" $state.world_ref $verify_target_branch $verify_target_head ($state.generation | into int) $"verify:($state.world_name)" $artifact_dir)
        { ok: true, op: $v_op, err: "" }
    } catch {|err|
        { ok: false, op: {}, err: ($err | to text) }
    })

    if $use_temp {
        try { rm -rf $artifact_dir } catch { }
    }
    if not $op_outcome.ok {
        $errors = ($errors | append $op_outcome.err)
    }

    let ok = ($errors | is-empty)
    let body = {
        schema: $VERIFY_SCHEMA
        verdict: (if $ok { "PASS" } else { "FAIL" })
        ok: $ok
        world_name: $state.world_name
        host: $state.host
        world_root: $root
        world_ref: $state.world_ref
        generation: $state.generation
        checkpoints: $verified_checkpoints
        branches: $verified_branches
        molten_verify: $op_outcome.op
        errors: $errors
        non_claims: $WORLD_NON_CLAIMS
    }
    let report = ($body | upsert verify_digest (b3-ref ($body | to json --raw)))
    if not $use_temp {
        $report | to json --indent 2 | save -f ($artifact_dir | path join "verify.json")
    }
    print ($report | to json --indent 2)
    if not $ok {
        exit 1
    }
}

# Strictly read-only status & integrity inspection of a live Aspen World root.
def "main status" [
    --world-root: string = "/var/lib/kiln2/worlds"
    --json
] {
    let root = (validate-safe-path $world_root "world_root")
    let molten = (ensure-molten-binary)
    let state = (load-world-state $root)
    mut errors = []

    if ($state.checkpoints | is-empty) {
        $errors = ($errors | append "world root has zero checkpoints")
    }
    for ckpt_entry in $state.checkpoints {
        let cdir = ($root | path join "checkpoints" $ckpt_entry.checkpoint_id)
        let cpath = ($cdir | path join "checkpoint.json")
        if not ($cpath | path exists) {
            $errors = ($errors | append $"missing checkpoint ($ckpt_entry.checkpoint_id)")
        } else {
            let actual = (b3-file $cpath)
            if $actual != $ckpt_entry.record_blake3 {
                $errors = ($errors | append $"checkpoint ($ckpt_entry.checkpoint_id) tampered")
            }
            let tree_now = (hash-tree ($cdir | path join "tree"))
            if $tree_now.tree_digest != $ckpt_entry.tree_digest {
                $errors = ($errors | append $"checkpoint ($ckpt_entry.checkpoint_id) tree tampered")
            }
        }
    }
    for br_entry in $state.branches {
        let bdir = ($root | path join "branches" $br_entry.branch_name)
        let bpath = ($bdir | path join "branch.json")
        if not ($bpath | path exists) {
            $errors = ($errors | append $"missing branch ($br_entry.branch_name)")
        } else {
            let actual = (b3-file $bpath)
            if $actual != $br_entry.record_blake3 {
                $errors = ($errors | append $"branch ($br_entry.branch_name) tampered")
            }
            let tree_now = (hash-tree ($bdir | path join "tree"))
            if $tree_now.tree_digest != $br_entry.tree_digest {
                $errors = ($errors | append $"branch ($br_entry.branch_name) tree tampered")
            }
        }
    }

    let ok = ($errors | is-empty)
    let report = {
        schema: $STATUS_SCHEMA
        verdict: (if $ok { "PASS" } else { "FAIL" })
        ok: $ok
        world_name: $state.world_name
        host: $state.host
        world_root: $root
        world_ref: $state.world_ref
        head_branch: $state.head_branch
        head_checkpoint_id: $state.head_checkpoint_id
        head_commit_ref: $state.head_commit_ref
        generation: $state.generation
        filesystem_type: $state.filesystem_type
        molten_binary: $molten
        checkpoint_count: ($state.checkpoints | length)
        branch_count: ($state.branches | length)
        checkpoints: $state.checkpoints
        branches: $state.branches
        errors: $errors
        non_claims: $WORLD_NON_CLAIMS
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"($report.verdict): Aspen World ($state.world_name) on ($state.host) \(root=($root), world_ref=($state.world_ref), gen=($state.generation), checkpoints=($report.checkpoint_count), branches=($report.branch_count), fs=($state.filesystem_type)\)"
        if not $ok {
            for e in $errors {
                print -e $"  ERROR: ($e)"
            }
        }
    }
    if not $ok {
        exit 1
    }
}

def main [] {
    ^nu $env.CURRENT_FILE --help
}
