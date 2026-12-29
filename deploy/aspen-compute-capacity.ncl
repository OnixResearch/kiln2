# Declarative Mantle-native Aspen Liquid Compute capacity & DAG sync contract manifest
# for OnixResearch/kiln2.
#
# Validated in-process via `mantle eval --no-cache deploy/aspen-compute-capacity.ncl`
# with zero `nix` invocations, canonical `/mantle/store` prefix, zero hardcoded host paths,
# and mandatory non-empty `non_claims`.
let NonEmptyString =
  std.contract.from_predicate (fun s => std.is_string s && std.string.length s > 0)
in

let NonEmptyStringArray =
  std.contract.from_predicate (fun arr =>
    std.is_array arr
    && std.array.length arr > 0
    && std.array.all (fun s => std.is_string s && std.string.length s > 0) arr
  )
in

let BoundedInt = fun min max =>
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= min && n <= max
  )
in

let AtLeastInt = fun min =>
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= min
  )
in

let forbidden_host_prefixes = [
  "/" ++ "home" ++ "/",
  "/" ++ "Users" ++ "/",
] in

let PortablePathString =
  std.contract.custom (fun _label value =>
    if !(std.is_string value) || std.string.length value == 0 then
      'Error { message = "path must be a non-empty String" }
    else if std.array.any (fun p => std.string.contains p value) forbidden_host_prefixes then
      'Error { message = "path contains a forbidden hardcoded host path prefix" }
    else
      'Ok value
  )
in

let PlacementProfileSpec = {
  target_artifact | PortablePathString,
  required_view_id | std.contract.Equal "view:host-cpu-ram",
  min_free_cpu_cores | AtLeastInt 1,
  min_free_memory_mib | AtLeastInt 512,
  min_free_storage_mib | AtLeastInt 1024,
  reservation_ttl_secs | BoundedInt 1 86400,
  require_distinct_destination_host | Bool,
  require_cgroup_v2_delegation | std.contract.Equal true,
}
in

let AspenComputeCapacityManifest = {
  schema | std.contract.Equal "kiln2.aspen-compute-capacity.v1",
  repo | std.contract.Equal "OnixResearch/kiln2",
  deploy_backend | std.contract.Equal "mantle",
  nix_invocations_allowed | std.contract.Equal 0,
  store_prefix | std.contract.Equal "/mantle/store",
  compute_subsystem | {
    crate_family | std.contract.Equal "molten-compute-capacity",
    agent_service | std.contract.Equal "aspen-compute-agent.service",
    runtime_binary | std.contract.Equal "molten",
    offer_schema | std.contract.Equal "molten.compute.offer.v1",
    offer_probe_argv | NonEmptyStringArray,
    offer_gres_argv | NonEmptyStringArray,
    reserve_argv_prefix | NonEmptyStringArray,
    placement_script | PortablePathString,
    static_host_fallback_allowed | std.contract.Equal false,
    forbid_shell_glue | std.contract.Equal true,
  },
  offer_freshness | {
    max_offer_age_secs | BoundedInt 1 300,
    require_live_agent_service | std.contract.Equal true,
    require_non_cordoned_host | std.contract.Equal true,
    require_cgroup_v2_delegation | std.contract.Equal true,
    require_inventory_blake3_ref | std.contract.Equal true,
  },
  cgroup_v2_reservation | {
    isolation_mode | std.contract.Equal "cgroup-v2",
    cgroup_v2_required | std.contract.Equal true,
    symlink_safe_materialization | std.contract.Equal true,
    min_ttl_secs | std.contract.Equal 1,
    default_ttl_secs | BoundedInt 1 86400,
    max_ttl_secs | std.contract.Equal 86400,
    unconditional_release_trap_required | std.contract.Equal true,
  },
  aspen_gc_lease_bounds | {
    min_ttl_secs | std.contract.Equal 1,
    default_ttl_secs | BoundedInt 1 2592000,
    max_ttl_secs | std.contract.Equal 2592000,
  },
  placement_profiles | {
    host_drain_evacuate | PlacementProfileSpec,
    cairn_self_build | PlacementProfileSpec,
    shadow_deploy | PlacementProfileSpec,
  },
  dag_sync_policy | {
    transport | std.contract.Equal "iroh-quic",
    crate_family | NonEmptyStringArray,
    vcs_gateway_service | std.contract.Equal "aspen-vcs-gateway.service",
    sync_script | PortablePathString,
    bao_chunk_bytes | std.contract.Equal 16384,
    require_ed25519_signature | std.contract.Equal true,
    store_prefix | std.contract.Equal "/mantle/store",
    ad_hoc_scp_forbidden | std.contract.Equal true,
  },
  non_claims | NonEmptyStringArray,
}
in

{
  schema = "kiln2.aspen-compute-capacity.v1",
  repo = "OnixResearch/kiln2",
  deploy_backend = "mantle",
  nix_invocations_allowed = 0,
  store_prefix = "/mantle/store",
  compute_subsystem = {
    crate_family = "molten-compute-capacity",
    agent_service = "aspen-compute-agent.service",
    runtime_binary = "molten",
    offer_schema = "molten.compute.offer.v1",
    offer_probe_argv = ["molten", "compute", "offers", "--json"],
    offer_gres_argv = ["molten", "compute", "offers", "--json", "--format", "fleet-gres"],
    reserve_argv_prefix = ["molten", "compute", "reserve"],
    placement_script = "scripts/aspen_compute_placement.nu",
    static_host_fallback_allowed = false,
    forbid_shell_glue = true,
  },
  offer_freshness = {
    max_offer_age_secs = 60,
    require_live_agent_service = true,
    require_non_cordoned_host = true,
    require_cgroup_v2_delegation = true,
    require_inventory_blake3_ref = true,
  },
  cgroup_v2_reservation = {
    isolation_mode = "cgroup-v2",
    cgroup_v2_required = true,
    symlink_safe_materialization = true,
    min_ttl_secs = 1,
    default_ttl_secs = 600,
    max_ttl_secs = 86400,
    unconditional_release_trap_required = true,
  },
  aspen_gc_lease_bounds = {
    min_ttl_secs = 1,
    default_ttl_secs = 86400,
    max_ttl_secs = 2592000,
  },
  placement_profiles = {
    host_drain_evacuate = {
      target_artifact = "workflows/host-drain-evacuate.ncl",
      required_view_id = "view:host-cpu-ram",
      min_free_cpu_cores = 2,
      min_free_memory_mib = 2048,
      min_free_storage_mib = 4096,
      reservation_ttl_secs = 900,
      require_distinct_destination_host = true,
      require_cgroup_v2_delegation = true,
    },
    cairn_self_build = {
      target_artifact = "workflows/cairn-self-build.ncl",
      required_view_id = "view:host-cpu-ram",
      min_free_cpu_cores = 4,
      min_free_memory_mib = 4096,
      min_free_storage_mib = 8192,
      reservation_ttl_secs = 1800,
      require_distinct_destination_host = false,
      require_cgroup_v2_delegation = true,
    },
    shadow_deploy = {
      target_artifact = "deploy/kiln2-shadow.ncl",
      required_view_id = "view:host-cpu-ram",
      min_free_cpu_cores = 2,
      min_free_memory_mib = 1024,
      min_free_storage_mib = 2048,
      reservation_ttl_secs = 1800,
      require_distinct_destination_host = false,
      require_cgroup_v2_delegation = true,
    },
  },
  dag_sync_policy = {
    transport = "iroh-quic",
    crate_family = ["molten-dag-sync", "molten-artifacts"],
    vcs_gateway_service = "aspen-vcs-gateway.service",
    sync_script = "scripts/aspen_dag_sync.nu",
    bao_chunk_bytes = 16384,
    require_ed25519_signature = true,
    store_prefix = "/mantle/store",
    ad_hoc_scp_forbidden = true,
  },
  non_claims = [
    "declarative Liquid Compute capacity manifest evaluation does not prove live aspen-compute-agent.service availability across physical cluster hosts",
    "cgroup v2 reservation bounds and resource floors do not guarantee uninterrupted workload execution under hardware faults or host power loss",
    "offline capacity contract validation does not substitute for live multi-host offer probing and reservation admission",
  ],
} | AspenComputeCapacityManifest
