#!/usr/bin/env nu
# Pure-Nushell thin CLI wrapper for Lattice-owned Ouroboros work execution in OnixResearch/kiln2.
#
# Lattice (not an interactive shell) owns durable workflow runs, Redb state, capability-tagged
# fleet task queues, durable approvals, orchestration rounds, and scheduler evaluation.
# Zero Nix, zero POSIX/Python shell glue, zero hardcoded host paths.

const QUEUE_NAME = "kiln2-aspen-ouroboros"
const SELF_BUILD_WORKFLOW = "kiln2-cairn-self-build"
const ORCHESTRATION_DEF = "deploy/ouroboros-orchestration.ncl"
const CLAIM_UNITS_MANIFEST = ".cairn/claim-units.ncl"
const WAVE_MANIFEST_SCHEMA = "kiln2.wave-dispatch-manifest.v1"
const COW_FENCE_SCHEMA = "kiln2.cow-workspace-fence-plan.v1"
const CAP_AUTONOMOUS = "autonomous-non-tcb"
const CAP_TCB_BAN5 = "tcb-human-ban5-required"
const ALLOWED_EXECUTORS = ["lattice", "herdr-kiln"]
const ALLOWED_COW_PROVIDERS = ["molten-vcs-core", "aspen-vcs-gateway", "aspen-world-branch"]
const DEFAULT_ASPEN_WORLD_ROOT = "/var/lib/kiln2/worlds"
const ASPEN_WORLDS_SCRIPT = "scripts/aspen_worlds.nu"
const TCB_PREFIXES = ["crates/kiln-conformance", "checks/octet-anti-theater", "verification/vermilion"]
const TCB_FILES = [
  "deny.toml"
  "dylint.toml"
  "mantle.ncl"
  "aspen.ncl"
  "workflows/pre-commit.ncl"
  "workflows/pre-commit-prelude.ncl"
  "crates/kiln-domain/src/capabilities.rs"
  "crates/kiln-domain/src/claims.rs"
  "crates/kiln-domain/src/drain.rs"
  "crates/kiln-domain/src/merge_train.rs"
  "crates/kiln-domain/src/authority.rs"
  "crates/kiln-domain/src/ouroboros.rs"
  "crates/kiln-domain/src/rsi.rs"
]
const DISPATCH_NON_CLAIMS = [
  "conflict-free footprints do not prove semantic commutativity across concurrent changes"
  "narrow Aspen fast-path fences and CoW workspaces do not bypass Rising-Tide or Ban 5 merge gates"
]

def resolve-data-dir [override: string]: nothing -> string {
  let trimmed = ($override | str trim)
  if not ($trimmed | is-empty) {
    return $trimmed
  }
  let env_dir = ($env.KILN2_LATTICE_DATA_DIR? | default "" | str trim)
  if not ($env_dir | is-empty) {
    return $env_dir
  }
  let home = ($env.HOME? | default "" | str trim)
  if ($home | is-empty) {
    error make { msg: "HOME is unset and neither --data-dir nor KILN2_LATTICE_DATA_DIR was provided" }
  }
  $home | path join ".local" "share" "kiln2" "lattice"
}

def lattice-scope-args [dir: string]: nothing -> list<string> {
  let cfg_path = ($dir | path join "config.ncl")
  if ($cfg_path | path exists) {
    ["-c", $cfg_path]
  } else {
    ["--data-dir", $dir]
  }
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

def validate-non-placeholder-digest [raw: string, field: string]: nothing -> string {
  let trimmed = ($raw | str trim)
  let stripped = ($trimmed | str replace -r '^(blake3:|b3:)' '')
  if not ($stripped =~ '^[0-9a-f]{64}$') {
    error make { msg: $"invalid BLAKE3 hex64 digest for ($field)" }
  }
  if (has-placeholder-hex-run $stripped) {
    error make { msg: $"synthetic repeated-hex placeholder digest forbidden for ($field)" }
  }
  $stripped
}

def is-verified-physical-host [raw: string]: nothing -> bool {
  let host = ($raw | str trim)
  ($host == "britton-desktop") or ($host == "aspen3") or ($host =~ '^spark-[A-Za-z0-9-]+$')
}

def normalize-unit [raw: string]: nothing -> string {
  let t = ($raw | str trim | str replace -r '/+$' '' | str replace -r '^\./' '')
  if ($t | is-empty) or ($t | str starts-with "/") or ($t | str contains '\') or (($t | split row "/") | any {|s| $s == ".." }) {
    error make { msg: $"invalid relative claim unit path: ($raw)" }
  }
  $t
}

def unit-intersects-tcb [unit: string]: nothing -> bool {
  let u = (normalize-unit $unit)
  let hit_prefix = ($TCB_PREFIXES | any {|p| ($u == $p) or ($u | str starts-with $"($p)/") or ($p | str starts-with $"($u)/") })
  let hit_file = ($TCB_FILES | any {|f| ($u == $f) or ($f | str starts-with $"($u)/") })
  $hit_prefix or $hit_file
}

def units-overlap [a: string, b: string]: nothing -> bool {
  let na = (normalize-unit $a)
  let nb = (normalize-unit $b)
  ($na == ".") or ($nb == ".") or ($na == $nb) or ($nb | str starts-with $"($na)/") or ($na | str starts-with $"($nb)/")
}

def validate-worker-executor [exec: string, context: string]: nothing -> string {
  let t = ($exec | str trim)
  if not ($t in $ALLOWED_EXECUTORS) {
    error make { msg: $"forbidden or unsupported worker executor '($exec)' for ($context); allowed: ($ALLOWED_EXECUTORS | str join ', ')" }
  }
  $t
}

def compute-blake3-hex [payload: string]: nothing -> string {
  let out = ($payload | ^b3sum --no-names | complete)
  if $out.exit_code != 0 {
    error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
  }
  validate-non-placeholder-digest ($out.stdout | str trim) "computed_digest"
}

def verify-claim-units-manifest [root: string]: nothing -> record {
  let manifest_path = ($root | path join $CLAIM_UNITS_MANIFEST)
  if not ($manifest_path | path exists) {
    error make { msg: $"missing ($CLAIM_UNITS_MANIFEST) at ($manifest_path)" }
  }
  let raw = (open --raw $manifest_path)
  if not ($raw =~ 'schema_version\s*=\s*1') {
    error make { msg: $"($CLAIM_UNITS_MANIFEST) must declare schema_version = 1" }
  }
  if not ($raw =~ 'units\s*=\s*\[') {
    error make { msg: $"($CLAIM_UNITS_MANIFEST) must declare non-empty units" }
  }
  { path: $CLAIM_UNITS_MANIFEST, schema_version: 1, digest: (compute-blake3-hex $raw) }
}

def inspect-change-claims [slug: string, root: string, repo: string]: nothing -> record {
  let out = (^cairn footprints kiln-claims $slug --root $root --repo $repo | complete)
  if $out.exit_code != 0 {
    error make { msg: $"cairn footprints kiln-claims failed for ($slug): ($out.stderr | str trim)" }
  }
  let parsed = ($out.stdout | from json)
  let unmapped = ($parsed.unmapped_paths? | default [])
  if not ($unmapped | is-empty) {
    error make { msg: $"unmapped .cairn/claim-units.ncl paths for ($slug): ($unmapped | str join ', ')" }
  }
  let exclusive = ($parsed.exclusive_units? | default [] | each {|u| normalize-unit $u })
  let shared = ($parsed.shared_append_paths? | default [] | each {|u| normalize-unit $u })
  let all_units = ($exclusive | append $shared)
  if ($all_units | is-empty) {
    error make { msg: $"change ($slug) declared zero claim units in footprint" }
  }
  if ($all_units | any {|u| $u == "." }) {
    error make { msg: $"whole-repo '.' claim is forbidden in parallel wave dispatch for ($slug)" }
  }
  $parsed | upsert exclusive_units $exclusive | upsert shared_append_paths $shared
}

def validate-cow-provider [provider: string, context: string]: nothing -> string {
  let t = ($provider | str trim)
  if not ($t in $ALLOWED_COW_PROVIDERS) {
    error make { msg: $"unsupported CoW workspace provider '($provider)' for ($context); allowed: ($ALLOWED_COW_PROVIDERS | str join ', ')" }
  }
  $t
}

def inspect-aspen-world-root [world_root: string, context: string]: nothing -> record {
  let trimmed = ($world_root | str trim)
  let bad_host_a = (["/", "home", "/"] | str join)
  let bad_host_b = (["/", "Users", "/"] | str join)
  if ($trimmed | is-empty) or ($trimmed | str contains "..") or ($trimmed | str contains $bad_host_a) or ($trimmed | str contains $bad_host_b) {
    error make { msg: $"unsafe or forbidden Aspen World root '($world_root)' for ($context)" }
  }
  let state_path = ($trimmed | path join "world.json")
  if not ($state_path | path exists) {
    error make { msg: $"aspen-world-branch provider requires initialized world.json at ($state_path) for ($context)" }
  }
  let raw = (open --raw $state_path)
  if ($raw | str contains $bad_host_a) or ($raw | str contains $bad_host_b) or (has-placeholder-hex-run $raw) {
    error make { msg: $"Aspen World state hygiene violation at ($state_path) for ($context)" }
  }
  let parsed = ($raw | from json)
  let world_ref = (validate-non-placeholder-digest ($parsed.world_ref? | default "") "aspen_world.world_ref")
  let head_ref = (validate-non-placeholder-digest ($parsed.head_commit_ref? | default "") "aspen_world.head_commit_ref")
  if (($parsed.non_claims? | default []) | is-empty) {
    error make { msg: $"Aspen World state at ($state_path) has empty non_claims" }
  }
  {
    world_root: $trimmed
    world_name: ($parsed.world_name? | default "kiln2-prod")
    world_ref: $"blake3:($world_ref)"
    head_commit_ref: $"blake3:($head_ref)"
    head_checkpoint_id: ($parsed.head_checkpoint_id? | default "")
    generation: ($parsed.generation? | default 1 | into int)
    helper_script: $ASPEN_WORLDS_SCRIPT
  }
}

def compile-wave-frontier [root: string, repo: string, wave_id: string, cow_provider: string = "aspen-vcs-gateway", world_root: string = "/var/lib/kiln2/worlds"]: nothing -> record {
  let provider = (validate-cow-provider $cow_provider $wave_id)
  let world_binding = if $provider == "aspen-world-branch" {
    inspect-aspen-world-root $world_root $wave_id
  } else {
    null
  }
  let manifest = (verify-claim-units-manifest $root)
  let ready_out = (^cairn implementation-ready --root $root | complete)
  if $ready_out.exit_code != 0 {
    error make { msg: $"cairn implementation-ready failed: ($ready_out.stderr | str trim)" }
  }
  let ready = ($ready_out.stdout | from json)
  let receipt_digest = (validate-non-placeholder-digest ($ready.receipt_hash? | default "") "cairn.receipt_hash")
  let selected = ($ready.selection? | default [] | sort-by change)

  mut candidates = []
  for item in $selected {
    let slug = ($item.change | str trim)
    let snap = (validate-non-placeholder-digest ($item.snapshot_digest? | default "") $"($slug).snapshot_digest")
    let claims = (inspect-change-claims $slug $root $repo)
    let all_units = (($claims.exclusive_units) | append ($claims.shared_append_paths))
    let touches_tcb = ($all_units | any {|u| unit-intersects-tcb $u })
    let cap_tag = if $touches_tcb { $CAP_TCB_BAN5 } else { $CAP_AUTONOMOUS }
    let base_cand = {
      item_id: $"cairn-($slug)"
      change: $slug
      repo: $repo
      snapshot_digest: $snap
      exclusive_units: $claims.exclusive_units
      shared_append_paths: $claims.shared_append_paths
      touches_tcb: $touches_tcb
      capability_tag: $cap_tag
      required_capabilities: ["aspen-core", "mantle-no-nix", $cap_tag]
      worker_executor: "lattice"
      cow_provider: $provider
    }
    let cand = if $provider == "aspen-world-branch" {
      $base_cand | upsert world_branch_spec {
        provider: "aspen-world-branch"
        world_root: $world_binding.world_root
        world_ref: $world_binding.world_ref
        base_checkpoint_id: $world_binding.head_checkpoint_id
        branch_id: $"world/($slug)"
        helper_script: $ASPEN_WORLDS_SCRIPT
      }
    } else {
      $base_cand
    }
    $candidates = ($candidates | append $cand)
  }

  mut admitted = []
  mut deferred = []
  for cand in $candidates {
    let cand_units = (($cand.exclusive_units) | append ($cand.shared_append_paths))
    mut conflicts = []
    for placed in $admitted {
      let placed_units = (($placed.exclusive_units) | append ($placed.shared_append_paths))
      let hit = ($cand_units | any {|cu| $placed_units | any {|pu| units-overlap $cu $pu } })
      if $hit {
        $conflicts = ($conflicts | append $placed.change)
      }
    }
    if ($conflicts | is-empty) {
      $admitted = ($admitted | append $cand)
    } else {
      $deferred = ($deferred | append {
        change: $cand.change
        conflicting_admitted_changes: ($conflicts | uniq | sort)
        units: $cand_units
      })
    }
  }

  let canonical = ({
    schema: $WAVE_MANIFEST_SCHEMA
    wave_id: $wave_id
    repo: $repo
    cow_provider: $provider
    manifest_digest: $manifest.digest
    cairn_receipt_hash: $receipt_digest
    admitted: $admitted
    deferred: $deferred
    non_claims: $DISPATCH_NON_CLAIMS
  } | to json --raw)
  let digest = (compute-blake3-hex $canonical)

  {
    schema: $WAVE_MANIFEST_SCHEMA
    wave_id: $wave_id
    repo: $repo
    cow_provider: $provider
    supported_cow_providers: $ALLOWED_COW_PROVIDERS
    aspen_world_binding: $world_binding
    claim_units_manifest: $manifest
    cairn_receipt_hash: $receipt_digest
    admitted_count: ($admitted | length)
    deferred_count: ($deferred | length)
    admitted: $admitted
    deferred: $deferred
    non_claims: $DISPATCH_NON_CLAIMS
    manifest_digest: $digest
  }
}

def evaluate-preflight-spawn [
  change: string
  host: string
  claim_id: string
  group_id: string
  generation: int
  fence_token: int
  fence_digest: string
  cow_lease_id: string
  base_digest: string
  worker_executor: string
  worker_caps: list<string>
  cow_provider: string
  active_scopes: list<string>
  root: string
  repo: string
  world_root: string = "/var/lib/kiln2/worlds"
]: nothing -> record {
  let _ = (verify-claim-units-manifest $root)
  let slug = ($change | str trim)
  if ($slug | is-empty) {
    error make { msg: "preflight-spawn requires non-empty --change" }
  }
  let exec = (validate-worker-executor $worker_executor $slug)
  if not (is-verified-physical-host $host) {
    error make { msg: $"unverified physical host '($host)' for ($slug): must be britton-desktop, aspen3, or spark-*" }
  }
  if ($claim_id | str trim | is-empty) or ($group_id | str trim | is-empty) {
    error make { msg: $"missing Aspen fast-path fence claim_id or group_id for ($slug)" }
  }
  if $generation < 1 or $fence_token < 1 {
    error make { msg: $"stale or zero Aspen fast-path fence generation=($generation) fence_token=($fence_token) for ($slug)" }
  }
  let valid_fence_digest = (validate-non-placeholder-digest $fence_digest "fence_digest")
  if ($cow_lease_id | str trim | is-empty) {
    error make { msg: $"missing CoW workspace lease id for ($slug)" }
  }
  let valid_cow_provider = (validate-cow-provider $cow_provider $slug)
  let world_binding = if $valid_cow_provider == "aspen-world-branch" {
    inspect-aspen-world-root $world_root $slug
  } else {
    null
  }
  let valid_base_digest = (validate-non-placeholder-digest $base_digest "base_digest")
  let claims = (inspect-change-claims $slug $root $repo)
  let all_units = (($claims.exclusive_units) | append ($claims.shared_append_paths))

  for active in $active_scopes {
    let na = ($active | str trim)
    if not ($na | is-empty) {
      if ($all_units | any {|u| units-overlap $u $na }) {
        error make { msg: $"overlapping wave footprint for ($slug) against active scope '($na)'" }
      }
    }
  }

  let touches_tcb = ($all_units | any {|u| unit-intersects-tcb $u })
  let required_tag = if $touches_tcb { $CAP_TCB_BAN5 } else { $CAP_AUTONOMOUS }
  if $touches_tcb and not ($CAP_TCB_BAN5 in $worker_caps) {
    error make { msg: $"non-TCB worker denied lease for TCB change ($slug); requires ($CAP_TCB_BAN5)" }
  }
  for cap in ["aspen-core", "mantle-no-nix", $required_tag] {
    if not ($cap in $worker_caps) {
      error make { msg: $"worker missing required capability '($cap)' for ($slug)" }
    }
  }

  let payload = ({
    schema: $COW_FENCE_SCHEMA
    change: $slug
    host: ($host | str trim)
    executor: $exec
    claim_id: ($claim_id | str trim)
    group_id: ($group_id | str trim)
    generation: $generation
    fence_token: $fence_token
    fence_digest: $valid_fence_digest
    cow_lease_id: ($cow_lease_id | str trim)
    cow_provider: $valid_cow_provider
    aspen_world_binding: $world_binding
    base_digest: $valid_base_digest
    capability_tag: $required_tag
    units: $all_units
    non_claims: $DISPATCH_NON_CLAIMS
  } | to json --raw)

  {
    schema: $COW_FENCE_SCHEMA
    change: $slug
    item_id: $"cairn-($slug)"
    physical_host: ($host | str trim)
    worker_executor: $exec
    capability_tag: $required_tag
    claim_id: ($claim_id | str trim)
    group_id: ($group_id | str trim)
    generation: $generation
    fence_token: $fence_token
    fence_receipt_digest: $valid_fence_digest
    cow_lease_id: ($cow_lease_id | str trim)
    cow_provider: $valid_cow_provider
    aspen_world_binding: $world_binding
    base_tree_digest: $valid_base_digest
    exclusive_units: $claims.exclusive_units
    shared_append_paths: $claims.shared_append_paths
    non_claims: $DISPATCH_NON_CLAIMS
    plan_digest: (compute-blake3-hex $payload)
  }
}

# Compile the maximal pairwise conflict-free Cairn wave frontier against `.cairn/claim-units.ncl`.
def "main plan-wave" [
  --root: string = "."
  --repo: string = "OnixResearch/kiln2"
  --wave-id: string = "wave-frontier"
  --cow-provider: string = "aspen-vcs-gateway"
  --world-root: string = "/var/lib/kiln2/worlds"
] {
  compile-wave-frontier $root $repo $wave_id $cow_provider $world_root | to json --indent 2 | print
}

# Fail-closed pre-spawn fencing gate verifying Aspen fast-path fence + CoW workspace binding.
def "main preflight-spawn" [
  --change: string
  --host: string
  --claim-id: string
  --group-id: string
  --generation: int
  --fence-token: int
  --fence-digest: string
  --cow-lease-id: string
  --base-digest: string
  --worker-executor: string = "lattice"
  --worker-caps: string = "aspen-core,mantle-no-nix,autonomous-non-tcb"
  --cow-provider: string = "aspen-vcs-gateway"
  --world-root: string = "/var/lib/kiln2/worlds"
  --active-scopes: string = ""
  --root: string = "."
  --repo: string = "OnixResearch/kiln2"
] {
  let caps = ($worker_caps | split row "," | each {|c| $c | str trim } | where {|c| not ($c | is-empty) })
  let active = ($active_scopes | split row "," | each {|c| $c | str trim } | where {|c| not ($c | is-empty) })
  evaluate-preflight-spawn $change $host $claim_id $group_id $generation $fence_token $fence_digest $cow_lease_id $base_digest $worker_executor $caps $cow_provider $active $root $repo $world_root
  | to json --indent 2
  | print
}

# Verify contracts/ouroboros-contracts.ncl hygiene, wave-frontier compilation, and negative-DENY guards.
def "main verify-dispatch-contract" [
  --root: string = "."
  --repo: string = "OnixResearch/kiln2"
] {
  let self_src = (open --raw $env.CURRENT_FILE)
  let bad_host_a = (["/", "home", "/"] | str join)
  let bad_host_b = (["/", "Users", "/"] | str join)
  let bad_sh = (["/", "bin", "/", "sh"] | str join)
  let bad_ba_sh = (["ba", "sh"] | str join)
  let bad_py = (["py", "thon3"] | str join)
  let bad_shell_re = (["(^|[^A-Za-z0-9_])(", $bad_ba_sh, "|", $bad_py, ")([^A-Za-z0-9_]|$)"] | str join)
  let stale_slug = (["cairn", "autonomous", "ouroboros", "daemon"] | str join "-")
  if ($self_src | str contains $bad_host_a) or ($self_src | str contains $bad_host_b) {
    error make { msg: "contract violation: hardcoded host path prefix in scripts/lattice_ouroboros.nu" }
  }
  if ($self_src | str contains $bad_sh) or ($self_src =~ $bad_shell_re) {
    error make { msg: "contract violation: forbidden shell-glue token in scripts/lattice_ouroboros.nu" }
  }
  if ($self_src | str contains $stale_slug) {
    error make { msg: "contract violation: stale archived Cairn slug in scripts/lattice_ouroboros.nu" }
  }
  if (has-placeholder-hex-run $self_src) {
    error make { msg: "contract violation: synthetic 16-char repeated-hex run in scripts/lattice_ouroboros.nu" }
  }

  let wave = (compile-wave-frontier $root $repo "verify-contract")
  if ($wave.non_claims | is-empty) {
    error make { msg: "contract violation: compiled wave manifest emitted empty non_claims" }
  }

  # Negative-DENY self-checks for pure Nushell guards.
  let synth_hex = (0..63 | each { "a" } | str join)
  let deny_placeholder = (try { validate-non-placeholder-digest $synth_hex "test"; false } catch { true })
  let deny_host = (not (is-verified-physical-host "unverified-laptop"))
  let allow_hosts = ((is-verified-physical-host "britton-desktop") and (is-verified-physical-host "aspen3") and (is-verified-physical-host "spark-01"))
  let detect_hier = (units-overlap "crates" "crates/kiln-lattice-compiler")
  let detect_whole = (units-overlap "." "scripts")
  let detect_tcb = (unit-intersects-tcb "crates/kiln-domain")
  let deny_exec = (try { validate-worker-executor (["ba", "sh"] | str join) "test"; false } catch { true })
  let allow_world_cow = ((try { (validate-cow-provider "aspen-world-branch" "test") == "aspen-world-branch" } catch { false }) and (try { (validate-cow-provider "aspen-vcs-gateway" "test") == "aspen-vcs-gateway" } catch { false }))
  let deny_cow_provider = (try { validate-cow-provider "raw-tmpdir" "test"; false } catch { true })
  if not ($deny_placeholder and $deny_host and $allow_hosts and $detect_hier and $detect_whole and $detect_tcb and $deny_exec and $allow_world_cow and $deny_cow_provider) {
    error make { msg: "contract violation: one or more negative-DENY dispatch guards failed" }
  }

  {
    schema: "kiln2.dispatch-contract-verification.v1"
    verdict: "PASS"
    wave_manifest_digest: $wave.manifest_digest
    admitted_count: $wave.admitted_count
    deferred_count: $wave.deferred_count
    checks: {
      ouroboros_contract_hygiene: true
      claim_units_manifest_valid: true
      deny_placeholder_digest: $deny_placeholder
      deny_unverified_host: $deny_host
      verified_physical_hosts: $allow_hosts
      hierarchical_prefix_overlap_detected: $detect_hier
      whole_repo_overlap_detected: $detect_whole
      tcb_intersection_detected: $detect_tcb
      deny_forbidden_executor: $deny_exec
      allow_aspen_world_branch_provider: $allow_world_cow
      deny_unknown_cow_provider: $deny_cow_provider
    }
    non_claims: $DISPATCH_NON_CLAIMS
  } | to json --indent 2 | print
}

# Import all Ouroboros & Cairn Lattice workflows into the persistent Lattice Redb store.
def "main sync" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let workflows = [
    "workflows/cairn-self-build.ncl"
    "workflows/ouroboros-bootstrap.ncl"
    "workflows/ouroboros-self-heal.ncl"
    "workflows/ouroboros-rollout.ncl"
    "workflows/rsi-campaign.ncl"
    "workflows/mantle-cas-bao.ncl"
  ]
  for wf in $workflows {
    let res = (^lattice ...$scope import $wf | complete)
    if $res.exit_code != 0 {
      error make { msg: $"lattice import failed for ($wf): ($res.stderr | str trim)" }
    }
    print ($res.stdout | str trim)
  }
  let val = (^lattice ...$scope orchestration validate $ORCHESTRATION_DEF | complete)
  if $val.exit_code != 0 {
    error make { msg: $"lattice orchestration validate failed: ($val.stderr | str trim) ($val.stdout | str trim)" }
  }
  print ($val.stdout | str trim)

  let auth_path = ($dir | path join "authority.ncl")
  if ($auth_path | path exists) {
    let val_json = (^lattice ...$scope orchestration validate --output json $ORCHESTRATION_DEF | complete)
    if $val_json.exit_code == 0 {
      let expected_hash = ($val_json.stdout | from json | get -o workflow_revision.content_hash | default "" | str trim)
      let auth_raw = (open --raw $auth_path)
      if ($expected_hash | is-not-empty) and (not ($auth_raw | str contains $"blake3:($expected_hash)")) {
        error make { msg: $"authority.ncl at ($auth_path) is stale \(does not match ($SELF_BUILD_WORKFLOW) revision blake3:($expected_hash)\); run `nu scripts/lattice_ouroboros.nu grant` to refresh hash-bound authority" }
      }
    }
  }
}

# Compile a maximal conflict-free wave from `cairn implementation-ready` and enqueue only
# admitted capability-tagged items into Lattice's durable queue (`kiln2-aspen-ouroboros`).
def "main enqueue-ready" [
  --data-dir: string = ""
  --run-id: int = 0
  --root: string = "."
  --repo: string = "OnixResearch/kiln2"
  --wave-id: string = "wave-frontier"
] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let wave = (compile-wave-frontier $root $repo $wave_id)
  mut enqueued = []
  for item in $wave.admitted {
    let caps = ($item.required_capabilities | each {|c| ["--cap", $c] } | flatten)
    let res = (^lattice ...$scope queue enqueue --queue $QUEUE_NAME --item-id $item.item_id --workflow $SELF_BUILD_WORKFLOW --run-id ($run_id | into string) --node-id "7" ...$caps --output json | complete)
    if $res.exit_code != 0 {
      error make { msg: $"lattice queue enqueue failed for ($item.item_id): ($res.stderr | str trim) ($res.stdout | str trim)" }
    }
    $enqueued = ($enqueued | append {
      item_id: $item.item_id
      change: $item.change
      exclusive_units: $item.exclusive_units
      shared_append_paths: $item.shared_append_paths
      touches_tcb: $item.touches_tcb
      capability_tag: $item.capability_tag
      worker_executor: $item.worker_executor
      queue_result: ($res.stdout | from json)
    })
  }
  {
    schema: "kiln2.lattice-ouroboros-enqueue.v1"
    queue: $QUEUE_NAME
    workflow: $SELF_BUILD_WORKFLOW
    wave_id: $wave.wave_id
    manifest_digest: $wave.manifest_digest
    enqueued_count: ($enqueued | length)
    deferred_count: $wave.deferred_count
    items: $enqueued
    deferred: $wave.deferred
    non_claims: $wave.non_claims
  } | to json --indent 2 | print
}

# Diagnose Lattice store, hash-bound config, and workflow readiness.
def "main doctor" [--data-dir: string = "", --output: string = "json"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let res = (^lattice ...$scope doctor --output $output | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice doctor failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Execute one Lattice-owned Cairn self-build run and return its persisted JSON summary.
def "main run" [--data-dir: string = "", --wave: string = "9b"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let cfg_path = ($dir | path join "config.ncl")
  let scope = (lattice-scope-args $dir)
  let effect_args = if ($cfg_path | path exists) { [] } else { ["--allow-local-effects"] }
  let res = (^lattice ...$scope run $SELF_BUILD_WORKFLOW ...$effect_args --output json --attr "repo=OnixResearch/kiln2" --attr $"wave=($wave)" | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice run failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Run one Lattice scheduler-daemon evaluation tick against the persistent store.
def "main scheduler-tick" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let scope = (lattice-scope-args $dir)
  let res = (^lattice ...$scope scheduler-daemon | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice scheduler-daemon failed: ($res.stderr | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Run one Lattice Ouroboros queue worker tick with fail-closed pre-spawn fencing before execution.
def "main worker-tick" [
  --data-dir: string = ""
  --worker-id: string = "kiln2-lattice-worker"
  --worker-executor: string = "lattice"
  --host: string = "britton-desktop"
  --claim-id: string = ""
  --group-id: string = ""
  --generation: int = 1
  --fence-token: int = 1
  --fence-digest: string = ""
  --cow-lease-id: string = ""
  --cow-provider: string = "aspen-vcs-gateway"
  --world-root: string = "/var/lib/kiln2/worlds"
  --base-digest: string = ""
  --active-scopes: string = ""
  --idle-self-build
  --root: string = "."
  --repo: string = "OnixResearch/kiln2"
] {
  let _ = (validate-worker-executor $worker_executor $worker_id)
  if not (is-verified-physical-host $host) {
    error make { msg: $"unverified physical host '($host)' for worker ($worker_id)" }
  }
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let cfg_path = ($dir | path join "config.ncl")
  let scope = (lattice-scope-args $dir)
  let effect_args = if ($cfg_path | path exists) { [] } else { ["--allow-local-effects"] }

  let sched_res = (^lattice ...$scope scheduler-daemon | complete)
  if $sched_res.exit_code != 0 {
    error make { msg: $"lattice scheduler-daemon failed: ($sched_res.stderr | str trim)" }
  }
  let scheduler_tick = { exit_code: $sched_res.exit_code, stdout: ($sched_res.stdout | str trim) }

  let reclaim_res = (^lattice ...$scope queue reclaim --queue $QUEUE_NAME --output json | complete)
  if $reclaim_res.exit_code != 0 {
    error make { msg: $"lattice queue reclaim failed: ($reclaim_res.stderr | str trim) ($reclaim_res.stdout | str trim)" }
  }
  let reclaimed = ($reclaim_res.stdout | from json)

  mut retired_archived: list<record> = []
  mut leased_item: any = null
  mut drain_steps = 0
  while $drain_steps < 32 {
    $drain_steps = ($drain_steps + 1)
    let lease_res = (^lattice ...$scope queue lease --queue $QUEUE_NAME --worker-id $worker_id --cap aspen-core --cap mantle-no-nix --cap autonomous-non-tcb --max-concurrent 1 --lease-timeout-ms 120000 --output json | complete)
    if $lease_res.exit_code != 0 {
      error make { msg: $"lattice queue lease failed: ($lease_res.stderr | str trim) ($lease_res.stdout | str trim)" }
    }
    let lease_trim = ($lease_res.stdout | str trim)
    let cand = if ($lease_trim | is-empty) or ($lease_trim == "null") {
      null
    } else {
      $lease_trim | from json
    }
    if $cand == null {
      $leased_item = null
      break
    }
    let cand_slug = ($cand.item_id | str replace -r '^cairn-' '')
    let active_dir = ($root | path join ".cairn" "changes" $cand_slug)
    let archive_hits = (try { glob ($root | path join ".cairn" "archive" $"*-($cand_slug)") } catch { [] })
    if (not ($active_dir | path exists)) and (not ($archive_hits | is-empty)) {
      let arch_path = ($archive_hits | sort | last | path basename)
      let retire_payload = ({ status: "retired_already_archived", slug: $cand_slug, archive: $arch_path } | to json --raw)
      let retire_digest = $"blake3:(compute-blake3-hex $retire_payload)"
      let comp_arch = (^lattice ...$scope queue complete --item-id $cand.item_id --lease-token $cand.lease_token --output-digest $retire_digest --output json | complete)
      if $comp_arch.exit_code != 0 {
        error make { msg: $"failed to retire already-archived queue item ($cand.item_id): ($comp_arch.stderr | str trim)" }
      }
      $retired_archived = ($retired_archived | append { item_id: $cand.item_id, slug: $cand_slug, archive: $arch_path, output_digest: $retire_digest })
      continue
    }
    $leased_item = $cand
    break
  }

  if $leased_item == null {
    if $idle_self_build {
      let run_res = (^lattice ...$scope run $SELF_BUILD_WORKFLOW ...$effect_args --output json --attr $"host=($host)" --attr "mode=ouroboros-dogfood-tick" | complete)
      if $run_res.exit_code != 0 {
        error make { msg: $"lattice run ($SELF_BUILD_WORKFLOW) failed during idle dogfood tick: ($run_res.stderr | str trim) ($run_res.stdout | str trim)" }
      }
      let run_stdout = ($run_res.stdout | str trim)
      let run_json = (try { $run_stdout | from json } catch { { raw: $run_stdout } })
      let run_status = ($run_json.status? | default "completed")
      {
        schema: "kiln2.lattice-ouroboros-worker-tick.v1"
        scheduler_tick: $scheduler_tick
        reclaimed: $reclaimed
        retired_archived: $retired_archived
        leased_item: null
        fence_plan: null
        run_status: $run_status
        dogfood_run: $run_json
        completed: null
        non_claims: $DISPATCH_NON_CLAIMS
      } | to json --indent 2 | print
      return
    }
    {
      schema: "kiln2.lattice-ouroboros-worker-tick.v1"
      scheduler_tick: $scheduler_tick
      reclaimed: $reclaimed
      retired_archived: $retired_archived
      leased_item: null
      fence_plan: null
      run_status: "idle"
      completed: null
      non_claims: $DISPATCH_NON_CLAIMS
    } | to json --indent 2 | print
    return
  }

  let slug = ($leased_item.item_id | str replace -r '^cairn-' '')
  let active = ($active_scopes | split row "," | each {|c| $c | str trim } | where {|c| not ($c | is-empty) })
  let fence_plan = (evaluate-preflight-spawn $slug $host $claim_id $group_id $generation $fence_token $fence_digest $cow_lease_id $base_digest $worker_executor ["aspen-core", "mantle-no-nix", $CAP_AUTONOMOUS] $cow_provider $active $root $repo $world_root)

  let run_res = (^lattice ...$scope run $SELF_BUILD_WORKFLOW ...$effect_args --output json --attr $"change=($slug)" --attr $"host=($fence_plan.physical_host)" --attr $"cow_lease=($fence_plan.cow_lease_id)" --attr $"fence_token=($fence_plan.fence_token)" | complete)
  if $run_res.exit_code != 0 {
    error make { msg: $"lattice run ($SELF_BUILD_WORKFLOW) failed for leased item ($leased_item.item_id): ($run_res.stderr | str trim) ($run_res.stdout | str trim)" }
  }
  let run_stdout = ($run_res.stdout | str trim)
  let run_json = (try { $run_stdout | from json } catch { { raw: $run_stdout } })
  let run_status = ($run_json.status? | default "completed")
  let output_digest = $"blake3:(compute-blake3-hex $run_stdout)"

  let comp_res = (^lattice ...$scope queue complete --item-id $leased_item.item_id --lease-token $leased_item.lease_token --output-digest $output_digest --output json | complete)
  if $comp_res.exit_code != 0 {
    error make { msg: $"lattice queue complete failed for ($leased_item.item_id): ($comp_res.stderr | str trim) ($comp_res.stdout | str trim)" }
  }
  let completed = ($comp_res.stdout | from json)

  {
    schema: "kiln2.lattice-ouroboros-worker-tick.v1"
    scheduler_tick: $scheduler_tick
    reclaimed: $reclaimed
    retired_archived: $retired_archived
    leased_item: $leased_item
    fence_plan: $fence_plan
    run_status: $run_status
    completed: $completed
    non_claims: $DISPATCH_NON_CLAIMS
  } | to json --indent 2 | print
}

# Grant hash-bound standalone effect authority for kiln2-cairn-self-build and emit config.ncl.
def "main grant" [--data-dir: string = "", --ttl: string = "30d"] {
  let dir = (resolve-data-dir $data_dir)
  mkdir $dir
  let auth_path = ($dir | path join "authority.ncl")
  let cfg_path = ($dir | path join "config.ncl")
  let res = (^lattice authority grant $SELF_BUILD_WORKFLOW --data-dir $dir --ttl $ttl --output $auth_path --write-config $cfg_path | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice authority grant failed: ($res.stderr | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Start a durable Lattice orchestration round using the hash-bound authority config.ncl.
def "main orchestrate" [--data-dir: string = "", --actor: string = "brittonr"] {
  let dir = (resolve-data-dir $data_dir)
  let cfg_path = ($dir | path join "config.ncl")
  if not ($cfg_path | path exists) {
    error make { msg: $"missing Lattice config at ($cfg_path); run `nu scripts/lattice_ouroboros.nu grant` first" }
  }
  let res = (^lattice -c $cfg_path orchestration start --actor $actor $ORCHESTRATION_DEF --output json | complete)
  if $res.exit_code != 0 {
    error make { msg: $"lattice orchestration start failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
  }
  print ($res.stdout | str trim)
}

# Inspect durable Lattice workflows, runs, and pending approvals.
def "main status" [--data-dir: string = ""] {
  let dir = (resolve-data-dir $data_dir)
  let scope = (lattice-scope-args $dir)
  print "=== Lattice Stored Workflows ==="
  ^lattice ...$scope workflow list
  print "=== Lattice Persisted Runs ==="
  ^lattice ...$scope runs list
  print "=== Lattice Pending Approvals ==="
  let app = (^lattice ...$scope approvals list | complete)
  if $app.exit_code == 0 {
    print ($app.stdout | str trim)
  } else {
    print "(none)"
  }
}

def main [] {
  ^nu $env.CURRENT_FILE --help
}
